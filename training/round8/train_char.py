"""Round 8: train the character CNN and score every row.

1. the full model on all training rows, early stopping on weighted validation log-loss -> best epoch E;
2. GroupKFold over the training rows (grouped by registrable domain), each fold model trained exactly E epochs,
   scoring its held-out fold: out-of-fold scores, so XGBoost never sees a score the CNN gave to a row it trained on;
3. validation, test and independent rows get the full model's score.
Writes char_model.json (what the server runs), char_scores.npy (aligned to rows.parquet) and char_report.json.

usage: python train_char.py [--filters 128] [--max-epochs 12] [--folds 5] [--batch 1024] [--lr 0.002] [--seed 0]
"""
import argparse
import copy
import json
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from common8 import B, W, legit_weights, load, ranking, weights
from sklearn.model_selection import GroupKFold
from torch import nn

from phishguard_detection import extract_features
from phishguard_detection.providers import char_model as cm

ap = argparse.ArgumentParser()
ap.add_argument("--filters", type=int, default=128)
ap.add_argument("--max-epochs", type=int, default=12)
ap.add_argument("--folds", type=int, default=5)
ap.add_argument("--batch", type=int, default=1024)
ap.add_argument("--lr", type=float, default=2e-3)
ap.add_argument("--seed", type=int, default=0)
a = ap.parse_args()
DIM, WIDTHS, PATIENCE = 32, (3, 5, 7), 2
dev = "cuda" if torch.cuda.is_available() else "cpu"
amp = dev == "cuda"
t_start = time.time()


class Net(nn.Module):
    """The numpy CharCNN's forward pass (providers/char_model.py), in torch."""

    def __init__(self):
        super().__init__()
        self.emb = nn.Embedding(len(cm.VOCAB) + 2, DIM, padding_idx=0)
        self.convs = nn.ModuleList(nn.Conv1d(DIM, a.filters, w) for w in WIDTHS)
        self.fc1, self.fc2, self.drop = nn.Linear(a.filters * len(WIDTHS), 128), nn.Linear(128, 1), nn.Dropout(0.3)

    def forward(self, ids):
        h = self.emb(ids).transpose(1, 2)
        h = torch.cat([F.relu(c(h)).amax(2) for c in self.convs], 1)
        return self.fc2(self.drop(F.relu(self.fc1(h)))).squeeze(1)


def to_dict(net, samples):
    def enc(t):
        return cm.encode_array(t.detach().cpu().numpy())

    return {"architecture": cm.ARCHITECTURE, "vocab": cm.VOCAB, "max_len": cm.MAX_LEN, "embedding": enc(net.emb.weight),
            "convs": [{"weight": enc(c.weight), "bias": enc(c.bias)} for c in net.convs],
            "dense": [{"weight": enc(f.weight), "bias": enc(f.bias)} for f in (net.fc1, net.fc2)], "samples": samples}


@torch.no_grad()
def logits(net, idx):
    net.eval()
    return torch.cat([net(IDS[idx[i:i + 4096]].long()).float() for i in range(0, len(idx), 4096)]).cpu().numpy()


def weighted_logloss(z, y, w):
    return float((w * (np.logaddexp(0, z) - y * z)).sum() / w.sum())


def fit(train, epochs, val=None, seed=0):
    """Train on rows `train`. With `val`, stop early and return the best epoch; otherwise run exactly `epochs`."""
    torch.manual_seed(seed)
    net = Net().to(dev)
    opt = torch.optim.AdamW(net.parameters(), lr=a.lr)
    scaler = torch.amp.GradScaler(dev, enabled=amp)
    w = torch.tensor(weights(rows, train), dtype=torch.float32, device=dev)
    y = torch.tensor(rows.label.values[train], dtype=torch.float32, device=dev)
    tr_t = torch.tensor(train, device=dev)
    g = torch.Generator(device="cpu").manual_seed(seed)
    if val is not None:
        yv, wv = rows.label.values[val], weights(rows, val)
    best = (np.inf, 0, None)
    hist = []
    for ep in range(1, epochs + 1):
        net.train()
        for b in torch.randperm(len(train), generator=g).to(dev).split(a.batch):
            with torch.autocast(dev, dtype=torch.float16, enabled=amp):
                z = net(IDS[tr_t[b]].long())
            loss = (F.binary_cross_entropy_with_logits(z.float(), y[b], reduction="none") * w[b]).mean()
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.step(opt)
            scaler.update()
        if val is not None:
            vl = weighted_logloss(logits(net, torch.tensor(val, device=dev)), yv, wv)
            hist.append(round(vl, 5))
            print(f"  epoch {ep}: validation weighted log-loss {vl:.5f} ({time.time() - t_start:.0f}s)", flush=True)
            if vl < best[0]:
                best = (vl, ep, copy.deepcopy(net.state_dict()))
            elif ep - best[1] >= PATIENCE:
                break
    if val is not None:
        net.load_state_dict(best[2])
        return net, best[1], hist
    return net


rows, X = load()
s = np.load(B + "split.npz")
tr, va = s["train"], s["val"]
# the text must be exactly what serving computes: recompute it through the server's own code on a random sample
n_chk = min(5000, len(rows))
chk = np.random.default_rng(5).choice(len(rows), n_chk, replace=False)
bad = sum(cm.text_for(extract_features(rows.served_url.values[i])) != rows.char_text.values[i] for i in chk)
assert bad == 0, f"{bad} of {n_chk} stored texts differ from text_for(extract_features(url))"
print(f"texts match the serving code on {n_chk} random rows; device {dev}", flush=True)
IDS = torch.from_numpy(cm.encode(list(rows.char_text.values)).astype(np.uint8)).to(dev)  # 97 ids fit one byte

t0 = time.time()
print("full model", flush=True)
net, E, hist = fit(tr, a.max_epochs, val=va, seed=a.seed)
full_s = time.time() - t0
z_all = logits(net, torch.arange(len(rows), device=dev))
scores = 1 / (1 + np.exp(-z_all.astype(np.float64)))

t0 = time.time()
folds = a.folds
for k, (f_tr, f_ho) in enumerate(GroupKFold(n_splits=folds).split(tr, groups=rows.registrable_domain.values[tr])):
    print(f"fold {k + 1}/{folds}: {E} epochs", flush=True)
    fnet = fit(tr[f_tr], E, seed=a.seed + 1 + k)
    scores[tr[f_ho]] = 1 / (1 + np.exp(-logits(fnet, torch.tensor(tr[f_ho], device=dev)).astype(np.float64)))
fold_s = time.time() - t0

# export, then check the numpy forward pass the server runs against torch on validation texts
rng = np.random.default_rng(9)
vsel = rng.choice(va, min(2000, len(va)), replace=False)
vtexts = list(rows.char_text.values[vsel])
d = to_dict(net, [])
numpy_scores = cm.CharCNN(d, check_samples=False).scores(vtexts)
torch_scores = 1 / (1 + np.exp(-logits(net, torch.tensor(vsel, device=dev)).astype(np.float64)))
parity = float(np.max(np.abs(numpy_scores - torch_scores)))
print(f"torch fp32 vs numpy on {len(vsel)} validation texts: max difference {parity:.2e}", flush=True)
assert parity < 1e-4, parity
# 100 stored check samples, computed with the numpy code the server runs. The texts are made up, so no link from the
# datasets (some carry tokens or addresses in their paths) ships inside the model file.
words = ["account", "verify", "secure", "login", "update", "news", "shop", "blog", "docs", "support", "wiki", "mail", "bank", "cloud", "app"]
st = [f"{rng.choice(words)}-{rng.choice(words)}{rng.integers(100)}/{rng.choice(words)}" + ("?id=" + str(rng.integers(10**6)) if i % 3 else "/")
      if i % 2 else "".join(rng.choice(list(cm.VOCAB), rng.integers(1, cm.MAX_LEN))) for i in range(100)]
d["samples"] = [{"text": t, "score": float(v)} for t, v in zip(st, cm.CharCNN(d, check_samples=False).scores(st), strict=True)]
cm.CharCNN(d)  # must load and reproduce its samples
Path(W + "char_model.json").write_text(json.dumps(d), encoding="utf-8")
np.save(W + "char_scores.npy", scores)
for stale in Path(W).glob("char_scores_numpy_*.npy"):
    stale.unlink()

yv, lw = rows.label.values[va], legit_weights(rows, va)
n_oof = len(tr)
report = {"filters": a.filters, "widths": list(WIDTHS), "dim": DIM, "device": dev, "best_epoch": E, "val_logloss_by_epoch": hist, "folds": folds,
          "val_cnn_alone": {"unweighted": ranking(yv, scores[va]), "shape_balanced": ranking(yv, scores[va], lw)},
          "oof_train_cnn_alone": ranking(rows.label.values[tr], scores[tr]),
          "parity_torch_vs_numpy": {"texts": int(len(vsel)), "max_abs_difference": parity},
          "seconds": {"full_model": round(full_s), "fold_models": round(fold_s), "total": round(time.time() - t_start)}, "train_rows": int(n_oof)}
Path(W + "char_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
print(json.dumps(report, indent=1))
