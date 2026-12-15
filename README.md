# Second Look

A free, browser-based checker for crypto and online-banking scams. Paste a suspicious message, website link, or wallet address and get a plain-English read on the red flags it contains.

**Status: beta.** This is a rule-based first version. It flags common patterns and does not guarantee that anything is safe.

Live demo: [add your link here]

## What it checks

| Input | Examples of what it flags |
|---|---|
| Message | Requests for a seed phrase or private key, fake urgency, fake support, remote-access requests, guaranteed returns, upfront fees, off-platform chat, secrecy |
| Website | Lookalike brand domains (including `c0inbase`-style swaps), punycode, raw IPs, shortened links, unusual endings, `@` tricks |
| Wallet address | Format validity, lookalike of an address you trust (address poisoning), history of a transfer you didn't make, requests from online-only contacts |

Everything runs in the browser. Nothing a user pastes is sent anywhere.

## How it works

1. **Clean.** Normalize Unicode, strip invisible characters, and un-defang links such as `hxxps://evil[.]com`.
2. **Match.** Run the text against 16 weighted rules, plus link and address checks.
3. **Score.** Add the weights of the rules that fired (capped at 100). Weak signals (weight 20 or less) count at half strength unless a stronger signal is also present, so one minor flag can't trigger a warning on its own. Scores of 15 or more read as suspicious, and 40 or more as very likely a scam.
4. **Explain.** Show each flag in plain English with next steps.

## Evaluation

The page includes a built-in test set of 45 hand-written messages (21 scam, 24 legitimate). It reports, at several cutoffs:

- scams caught, with a 95% Wilson confidence interval
- safe messages wrongly flagged, and precision
- which rules fire on scams versus safe messages

**Read this as a regression test, not as accuracy.** I wrote most of the examples knowing the rules, and 13 scams gives a wide interval.

### Error analysis log

The first version flagged 3 of 10 legitimate messages as suspicious:

| Message | Cause | Fix |
|---|---|---|
| Withdrawal notice: "arrive within 30 minutes" | "within N minutes" was treated as a threat on its own | It now counts only after an action verb ("verify ... within 12 hours") |
| "Read the compliance team's policy" | A single weak signal reached the warning cutoff | Weak signals now count at half strength unless a stronger one is present |
| "Send me the wire transfer confirmation" | "wire transfer" was flagged in any context | Ignored when followed by confirmation or receipt |

I then added 6 new legitimate and 3 new scam messages that I had not tuned on. Result: 0 of 16 legitimate messages flagged, and 11 of 13 scams caught. The 2 misses, a fake job offer and an order-confirmation callback scam, match no current rule. Fixing them means adding rules, and the new examples would then need a fresh held-out set to check the fix.

### Round 2: new rules, tested on a fresh batch

I added two rules (fake job offers and callback scams), then wrote 16 new messages (8 scam, 8 legitimate, including hard cases such as a real barista job posting and a real bank fraud alert). To avoid tuning on the answers, I scored the batch with the old rules first.

| | Scams caught | Legitimate flagged |
|---|---|---|
| Before the new rules | 3 of 8 | 0 of 8 |
| After | 5 of 8 | 0 of 8 |

On the full set of 45 messages, 18 of 21 scams are caught and 0 of 24 legitimate messages are flagged. The fresh batch also exposed a real bug: a trailing period on a link hid its unusual domain ending. That is fixed.

Still missed: a subscription-refund callback worded "To cancel and get a refund, phone ...", a caller posing as bank fraud staff, and a delivery-fee scam whose only signal is an unusual link ending. Fixing these without overfitting needs new data. Caveat: I wrote both the rules and the examples, so these numbers overstate real performance.

## Learning the weights from data

`train_weights.py` replaces hand-picked weights with learned ones.

```bash
pip install pandas numpy scikit-learn
python train_weights.py messages.csv
```

- Input: a CSV with columns `text`, `label` (1 = scam, 0 = legitimate), and optionally `source`.
- Steps: clean text, drop duplicates (to avoid train/test leakage), stratified 80/20 split, L2-regularized logistic regression with a missed scam costing twice a false alarm.
- Output: held-out precision and recall at several thresholds, a per-rule table, and `weights.json`.
- Paste `weights.json` into the "Try learned weights" box on the page to compare before and after.

`messages.csv` currently holds only the 45 starter examples, which is far too few to trust. Aim for a few hundred real messages with each rule firing at least 10 times. Remove names, numbers, and addresses from anything you add.

## Known limitations

- Rules find common patterns. New or well-written scams can score as clean.
- No blocklist lookups and no on-chain history yet.
- Weights are hand-picked until trained on real data.
- Public spam and phishing datasets are mostly email and SMS, so they may not match crypto DMs.
- Not financial or legal advice.

## Roadmap

- [ ] Collect a real labeled dataset and retrain the weights
- [ ] Re-pick the warning cutoffs on a held-out set
- [x] Add rules for fake job offers and callback scams
- [ ] Add rules for the remaining misses (see error analysis log)
- [ ] Check links and wallet addresses against public scam reports
- [ ] Add an AI layer that reads messages in context

## Skills used

Data cleaning, classification metrics (precision, recall, confusion matrix), confidence intervals, train/test splits, regularized regression, and error analysis, from MGT 3100 at Elon University.

Built by Gavin Oliveira.
