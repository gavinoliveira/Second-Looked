"""Learn rule weights for Second Look from labeled messages.

Usage:  python train_weights.py messages.csv
Input:  CSV with columns  text, label   (1 = scam, 0 = legitimate)
Output: a report in the terminal and weights.json to paste into the page.

Needs:  pip install pandas numpy scikit-learn
"""
import json, re, sys, unicodedata
import numpy as np, pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

I = re.I
# Same rules, same names, same patterns as the page. Keep them in sync.
RULES = {
 "Asks for your seed phrase or private key": r"(seed|recovery|secret)\s*(phrase|words)|private\s*key|12[- ]word|24[- ]word",
 "Asks you to connect or “validate” your wallet": r"(connect|sync|validate|verify|rectify|restore)\s+(your\s+)?wallet|wallet\s+(validation|verification|sync)",
 "Wants remote access to your device": r"anydesk|teamviewer|ultraviewer|remote\s*(access|desktop|control)|screen[- ]?shar",
 "Promises guaranteed or unrealistic returns": r"guarantee|risk[- ]free|no risk|double your|triple your|\b\d{2,}x\b|daily\s*(profit|return)s?|\d+(\.\d+)?%\s*(daily|weekly|per (day|week))",
 "Asks for a fee before you can withdraw or receive funds": r"(activation|release|withdrawal|processing|unlock|tax|gas)\s+fee|small (test )?(deposit|payment)",
 "Offers a free airdrop, prize, or giveaway": r"airdrop|giveaway|you['’]ve (won|been selected)|claim your (reward|tokens|prize|bonus)|free (tokens|crypto|bitcoin|eth)",
 "Pushes an investment from someone you just met": r"(trading|investment) (platform|app|mentor|group)|insider|my (uncle|aunt|mentor|teacher)|teach you|wrong number|(add|message|text) me on (whatsapp|telegram)",
 "Asks for payment that can’t be reversed": r"gift ?cards?|wire transfer(?!\s+(confirmation|receipt|confirmed))|bitcoin atm|send (usdt|usdc|btc|eth|crypto|bitcoin)|pay (in|with) (crypto|bitcoin|usdt)",
 "Creates false urgency or threats": r"(verify|validate|confirm|respond|act|reply|pay|send|claim)[^.!?\n]{0,40}within \d+ (hours?|minutes?)|(account|wallet).{0,25}(suspended|locked|compromised|restricted)|will be (closed|frozen|terminated)",
 "Uses pressure language": r"urgent|immediately|act now|last chance|final notice",
 "Asks you to keep it secret": r"(don['’]t|do not) (tell|share|mention)|keep (this|it) (secret|private|confidential|between us)",
 "Claims unusual activity and asks you to verify": r"we (noticed|detected)|(unusual|suspicious) (activity|login)|verify your (identity|account)",
 "Claims to be official support": r"(support|security|compliance|fraud|customer service) (team|department|agent|desk)|official (support|team)",
 "Offers easy money for simple online tasks": r"(\$\d[\d,]{2,}\s*(a|per|\/)\s*day|\$\d[\d,]{3,}\s*(a|per|\/)\s*week)[^.!?\n]{0,40}(task|online|remote|crypto|commission|no experience)|(task|online|remote|crypto|commission)[^.!?\n]{0,40}(\$\d[\d,]{2,}\s*(a|per|\/)\s*day|\$\d[\d,]{3,}\s*(a|per|\/)\s*week)|(simple|easy) (online |crypto )?(tasks?|jobs?)|(rate|like|review|boost)[^.!?\n]{0,25}(products?|videos?|ratings?|apps?|ads?)[^.!?\n]{0,60}(earn|paid|commission)",
 "Asks you to call a number about a charge you didn’t make": r"(if (this|that|it) (wasn['’]t|was not) you|did(n['’]t| not) (make|place|authorize)|unauthorized)[^.!?\n]{0,60}(call|contact|phone|dial)[^.!?\n]{0,40}\d{3}[-. )]*\d{3}[-. ]*\d{4}|(call|dial|phone)[^.!?\n]{0,30}\d{3}[-. )]*\d{3}[-. ]*\d{4}[^.!?\n]{0,40}(to (cancel|dispute|refund|stop)|right away|immediately)",
 "Moves the chat to a private app": r"whatsapp|telegram|signal|wechat",
}
ZW = re.compile("[\u200b-\u200f\u2060\ufeff]")
WARN = re.compile(r"[^.!?\n]*\b(never|do not|don['’]t)\s+(ask|share|give|enter|send)\b[^.!?\n]*(phrase|key|password|pin|code)[^.!?\n]*[.!?]?", I)

def clean(s):
    s = ZW.sub("", unicodedata.normalize("NFKC", str(s)))
    s = re.sub(r"\bhxxp(s?)", r"http\1", s, flags=I)
    s = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", s, flags=I)
    return re.sub(r"[ \t]+", " ", s).strip()

def features(text):
    body = WARN.sub("", text)
    return [int(bool(re.search(p, body, I))) for p in RULES.values()]

df = pd.read_csv(sys.argv[1]).dropna(subset=["text", "label"])
df["text"] = df["text"].map(clean)
df = df.drop_duplicates("text")           # duplicates across train and test would leak
df["label"] = df["label"].astype(int)
print(f"{len(df)} messages, {df.label.mean():.0%} scams")
if len(df) < 200:
    print("WARNING: under 200 messages. Treat everything below as a rough draft.")

X = np.array([features(t) for t in df.text]); y = df.label.values
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)

# L2-regularized logistic regression. A missed scam counts double a false alarm.
model = LogisticRegression(C=1.0, class_weight={0: 1, 1: 2}).fit(Xtr, ytr)
p = model.predict_proba(Xte)[:, 1]
print(f"\nHeld-out test set: {len(yte)} messages")
if len(set(yte)) == 2:
    print(f"ROC AUC: {roc_auc_score(yte, p):.2f}")
for t in (0.2, 0.35, 0.5, 0.65):
    pred = (p >= t).astype(int)
    tn, fp, fn, tp = confusion_matrix(yte, pred, labels=[0, 1]).ravel()
    print(f"  threshold {t:.2f}: caught {tp}/{tp+fn} scams, flagged {fp}/{fp+tn} safe, "
          f"precision {precision_score(yte, pred, zero_division=0):.2f}, recall {recall_score(yte, pred, zero_division=0):.2f}")

coef = model.coef_[0]
pos = np.clip(coef, 0, None)               # a rule that points toward "safe" gets weight 0
scale = 70 / pos.max() if pos.max() > 0 else 0
weights = {k: int(round(c * scale)) for k, c in zip(RULES, pos)}

print("\nRule                                                       scams  safe  coef  weight")
for i, k in enumerate(RULES):
    s, l = X[y == 1, i].mean(), X[y == 0, i].mean()
    n = int(X[:, i].sum())
    note = "  (fires <10 times, don't trust)" if n < 10 else ""
    print(f"{k[:56]:<58} {s:5.0%} {l:5.0%} {coef[i]:5.2f} {weights[k]:6d}{note}")

json.dump(weights, open("weights.json", "w"), ensure_ascii=False, indent=1)
print("\nWrote weights.json. Paste it into the page, then re-pick the warning cutoffs from the test-set table.")
