"""Experiment: candidate extra features (not yet in the schema) computed from the
normalized URL, to measure whether a schema 1.1 extension is worth it."""
import re, numpy as np, pandas as pd, math
from urllib.parse import urlsplit
from multiprocessing import Pool
from common5 import *
FREE_HOSTS = ("appspot.com","web.app","firebaseapp.com","github.io","herokuapp.com","azurewebsites.net","blogspot.com","wixsite.com",
 "weebly.com","000webhostapp.com","netlify.app","vercel.app","pages.dev","workers.dev","glitch.me","repl.co","ngrok.io","ngrok-free.app",
 "sharepoint.com","godaddysites.com","webflow.io","square.site","r2.dev","ipfs.io","s3.amazonaws.com","storage.googleapis.com","duckdns.org","myftp.org")
EXEC_EXT = re.compile(r"\.(php|asp|aspx|jsp|cgi|exe|zip|html?)$")
VOW = set("aeiou")
NAMES = ["host_digit_count","host_hyphen_count","host_dot_count","has_www","longest_host_label","host_label_digit_ratio",
         "host_max_consonant_run","path_exec_ext","path_html_ext","path_has_wp","path_token_count","longest_path_token",
         "path_digit_ratio","free_hosting","double_slash_in_path","query_value_max_len","host_vowel_ratio","subdomain_length",
         "path_has_email_like","tld_is_country"]
def f(url):
    s = urlsplit(url); h = (s.hostname or ""); path = s.path or "/"
    labels = h.split(".")
    reg_ = labels[-2] if len(labels) >= 2 else h
    letters = [c for c in h if c.isalpha()]
    run = mx = 0
    for c in h:
        if c.isalpha() and c not in VOW: run += 1; mx = max(mx, run)
        else: run = 0
    toks = [t for t in re.split(r"[/\-_.=&?]+", path) if t]
    last = path.rsplit("/", 1)[-1].lower()
    qv = [len(v) for kv in s.query.split("&") for v in kv.split("=")[1:]] if s.query else [0]
    sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
    return [sum(c.isdigit() for c in h), h.count("-"), h.count("."), h.startswith("www."), max((len(l) for l in labels), default=0),
            sum(c.isdigit() for c in reg_) / max(len(reg_), 1), mx, bool(re.search(r"\.(php|asp|aspx|jsp|cgi|exe|zip)$", last)),
            bool(re.search(r"\.html?$", last)), "/wp-" in path.lower(), len(toks), max((len(t) for t in toks), default=0),
            sum(c.isdigit() for c in path) / max(len(path), 1), any(h == d or h.endswith("." + d) for d in FREE_HOSTS),
            "//" in path, max(qv, default=0), (sum(c in VOW for c in letters) / len(letters)) if letters else 0, len(sub),
            "@" in path or "%40" in path.lower(), len(labels[-1]) == 2]
if __name__ == "__main__":
    rows, X = load()
    with Pool(4) as pool: E = np.array(pool.map(f, rows.url.values, chunksize=5000), dtype=np.float64)
    np.save(B + "X_extra.npy", E); print(E.shape)
