"""Round 9: the character-model ensemble and every row's score.

1. Full models: 3 seeds of each of two configurations on all training rows, each early-stopped on weighted validation log-loss
   (patience 2); each seed's best epoch is recorded.
   A: round 8's (dropout 0.3, AdamW weight decay 0.01, fixed lr 2e-3).
   B: dropout 0.5, dropout 0.1 on the embedding output (training only), weight decay 0.05, lr 1e-3 with cosine decay per step over --max-epochs.
2. The configuration whose 3-seed average (mean of logits, then sigmoid) has the higher shape-balanced validation PR AUC is chosen.
3. Out-of-fold scores, for the chosen configuration only: for each of its 3 seeds, GroupKFold over the training rows grouped by registrable
   domain (the same folds for every seed); each fold model trains exactly that seed's best epoch on the same lr schedule as its full model.
   Training rows get the sigmoid of the seed-averaged out-of-fold logits; all other rows the sigmoid of the averaged full-model logits.
Writes char_models.json (the 3 models the server runs, bundle format_version 2), char_scores.npy (aligned to rows.parquet), char_report.json.

usage: python train_char.py [--filters 128] [--max-epochs 12] [--folds 5] [--batch 1024] [--seeds 3]
"""
import argparse
import copy
import json
import math
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from common9 import B, W, legit_weights, load, ranking, weights
from sklearn.model_selection import GroupKFold
from torch import nn

from phishguard_detection import extract_features
from phishguard_detection.providers import char_model as cm

ap = argparse.ArgumentParser()
ap.add_argument("--filters", type=int, default=128)
ap.add_argument("--max-epochs", type=int, default=12)
ap.add_argument("--folds", type=int, default=5)
ap.add_argument("--batch", type=int, default=1024)
ap.add_argument("--seeds", type=int, default=3)
a = ap.parse_args()
DIM, WIDTHS, PATIENCE = 32, (3, 5, 7), 2
CONFIGS = {"A": {"dropout": 0.3, "emb_dropout": 0.0, "weight_decay": 0.01, "lr": 2e-3, "cosine": False},
           "B": {"dropout": 0.5, "emb_dropout": 0.1, "weight_decay": 0.05, "lr": 1e-3, "cosine": True}}
dev = "cuda" if torch.cuda.is_available() else "cpu"
amp = dev == "cuda"
t_start = time.time()


class Net(nn.Module):
    """The numpy CharCNN's forward pass (providers/char_model.py), in torch. Embedding dropout exists only in training."""

    def __init__(self, cfg):
        super().__init__()
        self.emb = nn.Embedding(len(cm.VOCAB) + 2, DIM, padding_idx=0)
        self.emb_drop = nn.Dropout(cfg["emb_dropout"])
        self.convs = nn.ModuleList(nn.Conv1d(DIM, a.filters, w) for w in WIDTHS)
        self.fc1, self.fc2, self.drop = nn.Linear(a.filters * len(WIDTHS), 128), nn.Linear(128, 1), nn.Dropout(cfg["dropout"])

    def forward(self, ids):
        h = self.emb_drop(self.emb(ids)).transpose(1, 2)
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
    idx = torch.as_tensor(idx, device=dev)
    return torch.cat([net(IDS[idx[i:i + 4096]].long()).float() for i in range(0, len(idx), 4096)]).cpu().numpy().astype(np.float64)


def weighted_logloss(z, y, w):
    return float((w * (np.logaddexp(0, z) - y * z)).sum() / w.sum())


def sigmoid(z):
    return 1 / (1 + np.exp(-z))


def fit(train, epochs, cfg, seed, val=None, tag=""):
    """Train on rows `train`. With `val`, stop early and return the best epoch; otherwise run exactly `epochs`.
    Cosine decay (config B) runs over a.max_epochs measured in epochs, so a fold model trained for fewer epochs follows the same lr curve."""
    torch.manual_seed(seed)
    net = Net(cfg).to(dev)
    opt = torch.optim.AdamW(net.parameters(), lr=cfg["lr"], weight_decay=cfg["weight_decay"])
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
        batches = torch.randperm(len(train), generator=g).to(dev).split(a.batch)
        for i, b in enumerate(batches):
            if cfg["cosine"]:
                lr = cfg["lr"] * 0.5 * (1 + math.cos(math.pi * (ep - 1 + i / len(batches)) / a.max_epochs))
                for grp in opt.param_groups:
                    grp["lr"] = lr
            with torch.autocast(dev, dtype=torch.float16, enabled=amp):
                z = net(IDS[tr_t[b]].long())
            loss = (F.binary_cross_entropy_with_logits(z.float(), y[b], reduction="none") * w[b]).mean()
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.step(opt)
            scaler.update()
        if val is not None:
            vl = weighted_logloss(logits(net, val), yv, wv)
            hist.append(round(vl, 5))
            print(f"  {tag} epoch {ep}: validation weighted log-loss {vl:.5f} ({time.time() - t_start:.0f}s)", flush=True)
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
yv, lw = rows.label.values[va], legit_weights(rows, va)
others = np.setdiff1d(np.arange(len(rows)), tr)  # every row the full models score; training rows get out-of-fold scores instead

# 1. full models, 3 seeds of each configuration
full = {}
t0 = time.time()
for name, cfg in CONFIGS.items():
    for seed in range(a.seeds):
        print(f"full model {name} seed {seed}", flush=True)
        net, E, hist = fit(tr, a.max_epochs, cfg, seed, val=va, tag=f"{name}{seed}")
        z = np.full(len(rows), np.nan)
        z[others] = logits(net, others)
        full[name, seed] = {"net": net, "epoch": E, "hist": hist, "z": z}
full_s = time.time() - t0

# 2. the configuration with the higher shape-balanced validation PR AUC (3-seed average of logits)
cfg_report = {}
for name, cfg in CONFIGS.items():
    zs = [full[name, k]["z"][va] for k in range(a.seeds)]
    p = sigmoid(np.mean(zs, axis=0))
    cfg_report[name] = {"params": cfg, "best_epochs": [full[name, k]["epoch"] for k in range(a.seeds)], "val_logloss_by_epoch": [full[name, k]["hist"] for k in range(a.seeds)],
                        "val_average_unweighted": ranking(yv, p), "val_average_shape_balanced": ranking(yv, p, lw),
                        "val_each_seed_shape_balanced_pr_auc": [ranking(yv, sigmoid(z), lw)["pr_auc"] for z in zs]}
    print(name, json.dumps({k: cfg_report[name][k] for k in ("best_epochs", "val_average_unweighted", "val_average_shape_balanced")}), flush=True)
chosen = max(CONFIGS, key=lambda n: cfg_report[n]["val_average_shape_balanced"]["pr_auc"])
cfg = CONFIGS[chosen]
print(f"chosen configuration: {chosen}", flush=True)

# 3. out-of-fold scores for the chosen configuration: the same folds for every seed, each fold model trained that seed's best epoch
t0 = time.time()
folds = list(GroupKFold(n_splits=a.folds).split(tr, groups=rows.registrable_domain.values[tr]))
oof = np.zeros((a.seeds, len(tr)))
for seed in range(a.seeds):
    E = full[chosen, seed]["epoch"]
    for k, (f_tr, f_ho) in enumerate(folds):
        print(f"seed {seed} fold {k + 1}/{a.folds}: {E} epochs", flush=True)
        fnet = fit(tr[f_tr], E, cfg, 1000 * (seed + 1) + k)
        oof[seed, f_ho] = logits(fnet, tr[f_ho])
        del fnet
fold_s = time.time() - t0
scores = sigmoid(np.mean([full[chosen, k]["z"] for k in range(a.seeds)], axis=0))
scores[tr] = sigmoid(oof.mean(axis=0))
assert np.isfinite(scores).all()

# export, then check the numpy ensemble the server runs against torch on validation texts
rng = np.random.default_rng(9)
vsel = rng.choice(va, min(2000, len(va)), replace=False)
vtexts = list(rows.char_text.values[vsel])
dicts = [to_dict(full[chosen, k]["net"], []) for k in range(a.seeds)]
numpy_scores = cm.CharEnsemble(dicts, check_samples=False).scores(vtexts)
torch_scores = sigmoid(np.mean([logits(full[chosen, k]["net"], vsel) for k in range(a.seeds)], axis=0))
parity = float(np.max(np.abs(numpy_scores - torch_scores)))
print(f"torch fp32 vs numpy ensemble on {len(vsel)} validation texts: max difference {parity:.2e}", flush=True)
assert parity < 1e-4, parity
# 100 stored check samples per model, computed with the numpy code the server runs. The texts are made up, so no link from the
# datasets (some carry tokens or addresses in their paths) ships inside the model file.
words = ["account", "verify", "secure", "login", "update", "news", "shop", "blog", "docs", "support", "wiki", "mail", "bank", "cloud", "app"]
st = [f"{rng.choice(words)}-{rng.choice(words)}{rng.integers(100)}/{rng.choice(words)}" + ("?id=" + str(rng.integers(10**6)) if i % 3 else "/")
      if i % 2 else "".join(rng.choice(list(cm.VOCAB), rng.integers(1, cm.MAX_LEN))) for i in range(100)]
for d in dicts:
    d["samples"] = [{"text": t, "score": float(v)} for t, v in zip(st, cm.CharCNN(d, check_samples=False).scores(st), strict=True)]
cm.CharEnsemble(dicts)  # must load and reproduce every model's samples
Path(W + "char_models.json").write_text(json.dumps(dicts), encoding="utf-8")
np.save(W + "char_scores.npy", scores)
for stale in Path(W).glob("char_scores_numpy_*.npy"):
    stale.unlink()

report = {"filters": a.filters, "widths": list(WIDTHS), "dim": DIM, "device": dev, "seeds": a.seeds, "folds": a.folds, "max_epochs": a.max_epochs, "configurations": cfg_report,
          "chosen": chosen, "chosen_params": cfg, "best_epochs_chosen": [full[chosen, k]["epoch"] for k in range(a.seeds)],
          "val_cnn_alone": {"unweighted": ranking(yv, scores[va]), "shape_balanced": ranking(yv, scores[va], lw)},
          "oof_train_cnn_alone": ranking(rows.label.values[tr], scores[tr]),
          "parity_torch_vs_numpy": {"texts": int(len(vsel)), "max_abs_difference": parity},
          "seconds": {"full_models": round(full_s), "fold_models": round(fold_s), "total": round(time.time() - t_start)}, "train_rows": int(len(tr))}
Path(W + "char_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
print(json.dumps(report, indent=1))
