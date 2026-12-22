# Round 10 plan: domain age, judged on a new test set

Written 2026-12-22, before any Round 10 data was collected or scored. The gate
below does not change after results are seen. If it says FAIL, nothing ships.

## Amendment, 2026-12-22, before any Round 10 data was collected

The gate is unchanged. These points were left open or are stricter:

- **Warning threshold:** validation false warnings must stay at or below 75% of
  v1's, not 100%. A threshold tuned to v1's exact rate would miss check (b) about
  half the time by chance alone.
- **Check (d):** if the test set holds fewer than 300 legitimate sites under a year
  old, more sites are drawn from the crawl in the same way until it does, with at
  most 30,000 extra lookups. They count for (d) only, never for F1, recall or the
  false-warning rate.
- **Blocking** stays v1's decision alone. A link v1 would block always counts as
  warned on, whatever the domain's age.
- **Shared hosting** (such as `github.io`) counts as "no age found", because the
  registry knows only the platform's age. So does a domain registered after the
  link was seen.
- **Excluded domains** are all 2,096,034 in the Round 6 source files, not only
  those sampled into its dataset.
- **Lookup limits:** each registry gets at most two hours per collection. A registry
  that refuses is left alone for as long as it asks; `.shop` allows about 10
  lookups, then asks for a 5-minute wait. Whatever is left over, picked at random,
  counts as "no age found".
- **Correction:** `.pl` lookups do work, with full certificate checks, once the
  standard `certifi` certificate list is used.

## Second amendment, 2026-12-22, before any model was fitted

The first legitimate sample was lumpy. Common Crawl's index is in address order, so
one random block gave dozens of neighbours: 114 of the 6,000 sites were `.bar`, and
they made up about a third of v1's false warnings. At most 8 sites now come from
one block, for training, validation and the test set. The legitimate training and
validation sites were drawn again, and the phishing sites kept. Only v1's scores
had been looked at. The first sample is kept in `data/round10/first-sample`.

## Why domain age

Rounds 8 and 9 levelled off at a test F1 of 0.916 and 0.917 with the link text as
the only input. A one-off probe on 2026-12-22 asked the public domain registries
(RDAP) when a small sample of domains was registered:

| Sample (120 sites each) | Age found | Registered within 90 days | v1 warns on (all sites in the group) |
| --- | ---: | ---: | ---: |
| New PhishTank sites | 95% | 84% | 71% of 280 |
| New CERT Polska sites | 84% | 92% | 50% of 1,935 |
| Common Crawl home pages | 68% | 0% | 1.2% of 1,500 |

- Among phishing sites v1 stayed silent on, 75% (PhishTank, 32 sites) and 91%
  (CERT Polska, 54 sites) were registered within 90 days.
- **The legitimate row flatters the idea.** Those pages come from a June 2026
  crawl, so none could be younger than about six months.
- Of 90 CERT Polska sites listed in mid-November, 70 lookups succeeded and all had
  a registration date. The other 20 were refused for asking too fast.
- A lookup took about 0.55 s (95% within about 1 s). The extension waits 2.5 s by
  default.
- `.ru`, `.de`, `.ro`, `.hu` and some other endings have no such service, and `.pl`
  lookups failed.

## The model

- **Base score:** the shipped `xgb-multisource-v1`, unchanged. No GPU is needed. If
  `round9-results.zip` is recovered, `xgb-charstack-v2` is a second base, and
  validation alone picks between them.
- **Second stage:** a logistic regression on the base score's logit and the
  domain's age band (up to 30 days, 90 days, 1 year, 2 years, older). An older
  domain can never raise the score.
- **No age found, or the setting is off:** the base score and its thresholds apply
  exactly as today.
- **Age is counted on the day a link was listed or crawled,** never on the day of
  the lookup. Round 6's links are not used for this stage: many of those domains no
  longer exist, so a missing record would give the answer away.
- **Warning threshold:** the best validation F1 among thresholds whose validation
  false-warning rate is no higher than v1's on the same links.

## Data

One link per registrable domain. Every domain in the Round 6 dataset is excluded,
and no domain appears in more than one part.

| Part | Phishing | Legitimate |
| --- | --- | --- |
| Training and validation | 3,000 CERT Polska sites listed 2026-06-22 to 2026-12-15; the latest third is validation | 6,000 sites from Common Crawl CC-MAIN-2026-51 (December 2026) |
| **Test** | Every CERT Polska site, and PhishTank link on a new site, listed or verified **2026-12-23 to 2027-01-05 (UTC)** | Other sites from the same crawl |

- **The test window opens after this plan was written,** so nobody has seen those
  links. It needs at least 3,000 phishing sites. If there are fewer, the window
  grows by 7 days at a time, before anything is scored.
- **Class mix:** 35% phishing, as in the Rounds 8 and 9 test part. F1 depends on
  this mix, so it is fixed here.
- **Shape:** CERT Polska lists domains, not full links. Legitimate links get the
  same share of home pages as the phishing links, so shape cannot give the answer
  away.
- **Sites with no age found stay in the test set** and are scored without it.
- **Lookups:** at most one a second per registry, slower when refused. Only domain
  names from these public lists are sent. No listed site is ever opened.
- **Terms:** CERT Polska allows any use, including commercial, and its name must not
  suggest endorsement. PhishTank as in Round 9. OpenPhish is not used.

## Release gate (fixed before collection)

On the test set, scored once, with domain age on:

- (a) F1 at the warning threshold is at least 0.92.
- (b) The false-warning rate is at most v1's on the same links.
- (c) Recall is at least v1's.
- (d) **New legitimate sites:** on legitimate test sites registered within a year (at
  least 300), at most 5% are warned on. A small business with a new website must
  not be punished for it.
- (e) With domain age off, every score is identical to v1's.

Also reported: the 95% range of each rate, results by source and by domain ending,
the share of sites with no age found, and false warnings on sites registered
within 90 days.

## If it passes

The server gets a **domain age setting, off by default**. When an administrator
turns it on, the server sends the registry the domain name only, never the full
link or who opened it, and caches the answer. `docs/SECURITY.md` says today that no
data goes to third parties, so it must describe this before the setting ships.

A pass may only be reported as "F1 of X with domain age turned on". A default
install keeps it off and performs as v1 does.

## Limits, stated in advance

- **Passing is uncertain.** Check (d) is the hardest: most newly registered domains
  are not phishing.
- Domain age does not help with phishing on hacked sites or shared hosting, whose
  domains are old. CERT Polska's list contains few of those, so the test set says
  little about them.
- CERT Polska covers scams aimed at people in Poland, including fake shops and
  investments, not only phishing.
- Common Crawl pages are likely, not proven, legitimate, and very new sites are
  rare in it.
- PhishTank lists only links still online, so ones taken down before the snapshot
  are missing.

## Schedule

1. **Now:** build the pipeline, collect the training and validation parts, choose
   the model and threshold, and freeze them by file hash.
2. **2027-01-06:** collect the test set once the window has closed, then score it
   once.

## Frozen model, 2026-12-22 (validation results, not the test)

`frozen10.json`, SHA-256
`668d7de1164e05aad36944b32ec1b329cdacf3285419c1a1c10739f91cc42d96`. The test window
had not opened. On 1,000 phishing and 2,000 legitimate validation sites:

| | Recall | False warnings | F1 at 35% phishing | Warned on, legitimate sites under a year old (168) |
| --- | ---: | ---: | ---: | ---: |
| v1 | 52.2% | 4.8% | 0.648 | 11.9% |
| Frozen model | 87.6% | 3.6% | 0.902 | 25.0% |

The threshold was chosen on these sites, so the frozen model's row is somewhat
flattering.

**It is expected to fail the gate.**

- (a) needs 0.92 and validation gives 0.902.
- (d) allows 5% and validation gives 25%. In effect the model warns on every domain
  up to 30 days old, and on most up to 90. v1 itself would miss (d).
- Exploration on the same sites found no variant that passes both. Round 8's model
  as the base was no better, alone (34.6% recall) or with age. Boosted trees on all
  63 features plus age reached 0.92 only by warning on 29% of new legitimate sites,
  and about 0.84 when held to 5%.
- **A trap for later rounds:** CERT Polska gives domains only, so 1% of the phishing
  links start with `www.` against 38% of the legitimate ones. A model trained on the
  63 features here learns that difference. The frozen model does not depend on it:
  with every link in one form its F1 is 0.901.
- Some "legitimate" sites under 90 days old have gambling or piracy names, so their
  label is doubtful.

A plain rule, with nothing fitted, measured on all 9,000 sites:

| | Recall | False warnings | Warned on, legitimate sites under a year old (506) |
| --- | ---: | ---: | ---: |
| v1 | 54.5% (1,636 of 3,000) | 4.6% (274 of 6,000) | 10.1% |
| v1, or registered within 30 days | 74.3% (2,229) | 4.9% (294) | 14.0% |
| v1, or registered within 90 days | 83.7% (2,510) | 6.0% (359) | 26.9% |

## How to run

From the repository root, with the project's `.venv`. No GPU is needed.

```
python -m pytest training/round10                  # checks, no network
python training/round10/collect10.py trainval      # up to about 2 hours, at the registries' pace
python training/round10/fit10.py                   # writes frozen10.json, once
python training/round10/collect10.py test          # refuses to run before 2027-01-06 00:00 UTC
python training/round10/eval10.py                  # scores the test part once and prints the gate
```

`PG_SMOKE=1` runs the same steps on a few sites in under two minutes, into
`data/round10-smoke`. Its test part uses sites listed 17 to 21 December, and its
results mean nothing. An interrupted collection can be started again: it keeps
the registration dates it already has.

| File | What it does |
| --- | --- |
| `common10.py` | the second stage, the registry lookups, CERT Polska, PhishTank and Common Crawl |
| `collect10.py` | picks one link per new site and finds its domain's age on the day it was seen |
| `fit10.py` | fits the second stage, picks the warning threshold, writes `frozen10.json` |
| `eval10.py` | the release gate, written to `data/round10/eval10.json` |
| `test_round10.py` | checks of the logic |
