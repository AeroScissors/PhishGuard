# Model card: xgb-multisource-v1

The trained model that ships with PhishGuard. All figures below come from the
model's own files (`models/xgb-multisource-v1/manifest.json` and
`metrics.json`) and the [Round 6 comparison](../training/round6/README.md#results-and-release-gate).
The sections that say so use later checks. None of them was measured on real company traffic.

| | |
| --- | --- |
| Model | `xgb-multisource-v1`, version 1.0.0, an XGBoost classifier saved as XGBoost JSON |
| Trained | 2026-12-13 |
| Input | The link's address only: the 63 URL features of feature schema 1.1.0. The page is never visited. |
| Output | A phishing score from 0 to 1, and for each link the features that raised or lowered it (TreeSHAP) |
| At install | Active in warnings-only mode: it decides and explains every link, warns from a score of 0.98, and never blocks on its own. A link the heuristic rules rate High risk is flagged too. An administrator can change the threshold, let it block, or return to the rules on the **Models and metrics** page. |
| Thresholds | The model file suggests suspicious at 0.881 and high risk at 0.984, both chosen on validation data only. A fresh install raises suspicious to 0.98 ([why](#the-threshold-used-at-install)). |

## Intended use

One signal, next to the administrator's allow and block lists and the threat
feeds, for warning staff about phishing links in the browser. It is not a page
or email scanner, and a low score does not prove a site is safe.

## Training data

URL text only. Phishing: PhiUSIIL (Prasad and Chandra 2024, CC BY 4.0),
Phishing.Database inactive links (MIT) and the ealvaradob/phishing-dataset
URLs. Legitimate: pages from the Common Crawl CC-MAIN-2026-25 index (home pages
and deeper links), PhiUSIIL legitimate URLs (40,000 sampled) and the ealvaradob
legitimate URLs. Duplicates, conflicting labels and crawled pages on listed
phishing domains were removed, with at most 5 URLs per source, label and site.
PhishTank, OpenPhish and the Tranco top-sites list could not be reached from
the training environment, so they were not used.

The pool was split by registrable domain, so no site appears in two parts:
438,546 URLs for training, 145,852 for validation and 146,429 for the
held-out test.

## Held-out test results

146,429 URLs from sites the model never saw in training or tuning; 34.6% of
them are phishing.

| Threshold | Precision | Recall | F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: |
| Suspicious, 0.881 | 97.74% | 75.92% | 0.855 | 0.93% |
| High risk, 0.984 | 99.69% | 58.21% | 0.735 | 0.10% |

ROC AUC 0.980, PR AUC 0.969.

Confusion matrix at the suspicious threshold:

| | Flagged as phishing | Not flagged |
| --- | ---: | ---: |
| Phishing (50,733) | 38,519 | 12,214 |
| Legitimate (95,696) | 889 | 94,807 |

Confusion matrix at the high-risk threshold:

| | Flagged as phishing | Not flagged |
| --- | ---: | ---: |
| Phishing (50,733) | 29,534 | 21,199 |
| Legitimate (95,696) | 91 | 95,605 |

## Independent results

Round 5 used separate sets that were never used for training, tuning or
thresholds: 262,936 phishing and 82,434 legitimate URLs, none of them on a site
in the training pool. The legitimate links come from a separate Common Crawl
snapshot and curated GitHub lists, so they are likely, not proven, safe.

| Threshold | Precision | Recall | F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: |
| Suspicious, 0.881 | 99.30% | 67.08% | 0.801 | 1.50% |
| High risk, 0.984 | 99.88% | 50.02% | 0.667 | 0.19% |

At the suspicious threshold the model flagged 176,378 phishing links and missed
86,558, and it flagged 1,238 legitimate links and passed 81,196.

The later Round 6 comparison, on 389,032 different URLs, measured 65.68% of
phishing caught and 2.14% of legitimate links warned at the same threshold. It
also warned on 4.60% of 22,275 popular sites' home pages, and on 86.87% of the
716 popular `.net` home pages among them.

A later check in [Round 10](../training/round10/README.md) used newer sites that
are in none of the training sources: 3,000 malicious home pages that CERT Polska
listed between June and December 2026, and 6,000 home pages from the December 2026
Common Crawl. The model caught 54.5% of the malicious sites and warned on 4.6% of
the others, more often than in the results above. About 29% of those false warnings
were on `.net` sites.

Precision depends on how much of a test set is phishing. These sets are mostly
phishing; in everyday browsing phishing is rare, so a larger share of the
model's warnings will be mistakes.

## The threshold used at install

A fresh install warns from 0.98 instead of the suggested 0.881. At 0.881 the
model also warned on genuine pages people use daily, such as HDFC and SBI
sign-in pages and Google Docs links, and on 16 of 24 well-known `.net` sites
typed without `www.`. At 0.984 two of those `.net` sites were still flagged.

Checked on 22 December 2026, reading addresses only:

| Links | Warned at 0.881 | Warned at 0.98 | At install (0.98, or rules High) | Rules alone |
| --- | ---: | ---: | ---: | ---: |
| 6,000 legitimate pages, independent crawl | 0.93% | 0.18% | 0.22% | 1.33% |
| 6,000 legitimate home pages, independent crawl | 1.45% | 0.13% | 0.18% | 1.50% |
| 6,000 other home pages, December 2026 (Round 10) | 4.57% | 1.95% | 1.95% | 0.33% |
| 3,000 malicious sites, June to December 2026 (Round 10) | 54.5% | 47.0% | 47.0% | 0.2% |

The trade is fewer false warnings for fewer catches: at the nearby 0.984 the
model caught 50.0% of the independent phishing links instead of 67.1%, and its
held-out F1 is 0.735 instead of 0.855. The value 0.98 was picked after looking
at these checks and at the guided tour's example links, not on a separate
validation set, so read this table as a description, not as a fresh test.

## Targets not met

- **Held-out F1 of at least 0.92:** not met (0.855 at the suspicious threshold).
- **Over 90% of phishing caught with under 1% false warnings on independent
  data:** not met (67.1% at 1.50%).

This is why the model starts in warnings-only mode, at a strict threshold.
[Known limitations](KNOWN_LIMITATIONS.md#detection) lists the sites it warns on
wrongly, including some Google Docs, Zoom and sign-in pages, and `.net` and
`.app` home pages, most of them at the suggested 0.881. Add such sites to the
allow list before lowering the threshold or letting it block.

## Round 8 candidate (not shipped)

`xgb-charstack-v1` adds a small character model that reads the address letter
by letter. Its score is one more input to XGBoost, next to the same 63
features, so the reasons stay in plain English. It was trained in
[Round 8](../training/round8/README.md) on Round 6's data and split. Its warning
threshold is the one with the best validation F1 among those with at most 2%
false warnings. It passed three of the five release-gate checks fixed before
training, so it does not ship and `xgb-multisource-v1` stays.

| At each model's warning threshold | Precision | Recall | F1 | False warnings |
| --- | ---: | ---: | ---: | ---: |
| Round 6 test part, `xgb-charstack-v1` | 96.2% | 87.4% | 0.916 | 1.90% |
| Round 6 test part, `xgb-multisource-v1` | 98.7% | 77.1% | 0.866 | 0.58% |
| Independent sets, `xgb-charstack-v1` | 98.6% | 75.1% | 0.852 | 2.95% |
| Independent sets, `xgb-multisource-v1` | 98.8% | 65.7% | 0.789 | 2.13% |

- **Failed:** test F1 of at least 0.92 (0.916), and false warnings on the
  independent sets no higher than v1's (2.95% against 2.13%).
- **Passed:** recall on the independent sets at least v1's, and false warnings
  on the Majestic top-30,000 home pages and on its `.net` home pages no higher
  than v1's.

It catches more phishing, but on the independent sets it warns on about 1 in 34
legitimate links, against 1 in 47 for v1.

## Round 9 candidate (not shipped)

`xgb-charstack-v2` averages three character models instead of one and caps
false warnings at 1.5% on validation when setting its warning threshold. It was
trained in [Round 9](../training/round9/README.md) on the same data and split.
It passed five of the seven release-gate checks fixed before training, so it
does not ship and `xgb-multisource-v1` stays.

| At each model's warning threshold | Precision | Recall | F1 | False warnings |
| --- | ---: | ---: | ---: | ---: |
| Round 6 test part, `xgb-charstack-v2` | 97.0% | 87.0% | 0.917 | 1.47% |
| Round 6 test part, `xgb-multisource-v1` | 98.7% | 77.1% | 0.866 | 0.58% |
| Independent sets, `xgb-charstack-v2` | 98.7% | 76.1% | 0.859 | 2.78% |
| Independent sets, `xgb-multisource-v1` | 98.8% | 65.7% | 0.789 | 2.13% |

On the 147,926 test links, `xgb-charstack-v2` caught 45,574 phishing links and
missed 6,798. It warned on 1,405 legitimate links and passed 94,149.

- **Failed:** test F1 of at least 0.92 (0.9174), and false warnings on the
  independent sets no higher than v1's (2.78% against 2.13%). The rise
  comes mainly from Common Crawl home pages: 4.23% against 1.52%.
- **Passed:** recall on the independent sets, both Majestic home-page checks,
  and both checks on fresh links.
- **Fresh links**, on sites not in the training data: it caught 82.1% of 403
  links PhishTank listed on 21 December 2026 (UTC), against v1's 76.7%.
  The 95% ranges overlap (78.1% to 85.6%, and 72.3% to 80.5%), so that gain is
  not certain. It warned on 2.94% of 25,816 less popular Majestic home pages
  against v1's 5.28%.

Rounds 8 and 9 were both judged on this test part, and Round 9 was planned as the
last. Another attempt at 0.92 needs a new test set.

## For comparison

| On the round-5 independent sets | Phishing caught | Legitimate links warned |
| --- | ---: | ---: |
| `xgb-multisource-v1`, suspicious threshold | 67.1% | 1.50% |
| `lr-baseline-v1`, threshold 0.5 | 95.8% | 85.5% |
| Heuristic rules (the default decision) | 11.4% | 0.55% |

`lr-baseline-v1` is a logistic regression trained on PhiUSIIL alone. On its own
held-out sites it reached precision 99.6%, recall 98.7% and F1 0.991, but those
sites come from the same single dataset. On new data it warned on most
legitimate links, so it ships for comparison only and should not be activated.

## Retraining

`phishguard retrain` trains a new candidate from a base dataset and the
false-positive reports an administrator approved, and shows its metrics before
anyone can activate it. See the [developer guide](DEVELOPER_GUIDE.md) and the
[ML training handover](ML_TRAINING_HANDOVER.md).
