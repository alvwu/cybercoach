# Third-Party Data Attributions

CyberCoach uses two third-party datasets. These are **not covered by the MIT
license** that applies to the source code — they are governed by the terms of
their original providers. Before redistributing this repo (or a fork) with the
`data/` folder populated, confirm you are complying with each provider's
current terms.

---

## 1. PhishTank — `data/verified_online.csv`

- **Source:** https://phishtank.org/developer_info.php
- **Provider:** OpenDNS / Cisco
- **Usage in CyberCoach:** cross-reference user-submitted URLs against the
  verified phishing URL database.
- **Attribution required:** yes.

> Data courtesy of PhishTank, an information-sharing community for
> anti-phishing efforts. https://phishtank.org

**If you fork or redistribute this repo**, review PhishTank's current Terms of
Use before re-publishing the CSV. The recommended approach is to **not commit
the CSV** and instead have each deployer download their own copy via the
PhishTank developer feed — that way attribution and freshness are both handled
at the source.

---

## 2. Kaggle Phishing Email Dataset — `data/phishing_email.csv`

- **Source:** https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset
- **Provider:** Kaggle user `naserabdullahalam` (dataset author)
- **Usage in CyberCoach:** sample phishing emails shown via the "🎲 Random
  Real Phish" example button.
- **License:** check the dataset page for the current license tag (Kaggle
  datasets vary — commonly CC0, CC-BY, or "Other"). Confirm before
  redistributing.

---

## Recommended: don't commit the CSVs

The simplest way to avoid any redistribution-terms risk is to add the CSVs to
`.gitignore` and document the download steps in `README.md`. That also keeps
the repo small (the two CSVs are ~20 MB combined) and ensures deployers get
fresh data.

To do so, add these lines to `.gitignore`:

```
data/verified_online.csv
data/phishing_email.csv
```

CyberCoach already degrades gracefully when either file is missing — the
heuristic engine still runs, and the "Random Real Phish" button is simply
hidden.
