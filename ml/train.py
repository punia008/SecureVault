"""Trains a hashed logistic-regression model (pure Python, no libraries) and writes it for the app.
usage: python3 -I train.py host|text TRAIN.tsv TEST.tsv OUT.svm REPORT.txt   (tsv: label<TAB>item, label 1 = scam)"""
import sys, random, math, struct, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import host_features, text_features, vec, score

kind, train_p, test_p, out_p, rep_p = sys.argv[1:6]
BITS = 18 if kind == "host" else 17
feat = host_features if kind == "host" else text_features
EPOCHS = 4 if kind == "host" else 12

def load(p):
    rows = []
    for line in open(p, encoding="utf-8"):
        lab, _, item = line.rstrip("\n").partition("\t")
        if item: rows.append((int(lab), item))
    return rows

train, test = load(train_p), load(test_p)
random.seed(7)
pos = sum(l for l, _ in train); neg = len(train) - pos
wpos, wneg = len(train) / (2 * pos), len(train) / (2 * neg)  # balance the classes
X = [(l, vec(feat(s), BITS)) for l, s in train]
w = [0.0] * (1 << BITS); g2 = [1e-8] * (1 << BITS)
LR, L2 = 0.5, 1e-6
for ep in range(EPOCHS):
    random.shuffle(X); loss = 0.0
    for l, v in X:
        p = score(w, v); cw = wpos if l else wneg
        loss += -cw * math.log(max(p if l else 1 - p, 1e-12))
        g = cw * (p - l)
        for i, x in v.items():
            gi = g * x + L2 * w[i]; g2[i] += gi * gi; w[i] -= LR * gi / math.sqrt(g2[i])
    print(f"epoch {ep+1}: loss {loss/len(X):.4f}", flush=True)

T = [(l, score(w, vec(feat(s), BITS)), s) for l, s in test]
def stats(th):
    tp = sum(1 for l, p, _ in T if l and p >= th); fn = sum(1 for l, p, _ in T if l and p < th)
    fp = sum(1 for l, p, _ in T if not l and p >= th); tn = sum(1 for l, p, _ in T if not l and p < th)
    return tp, fp, tn, fn
lines = [f"{kind} model: {len(train)} training rows ({pos} scam), {len(test)} test rows ({sum(l for l,_,_ in T)} scam)"]
for th in (0.5, 0.7, 0.8, 0.9, 0.95):
    tp, fp, tn, fn = stats(th)
    lines.append(f"threshold {th:.2f}: catches {tp/(tp+fn):.1%} of scams, wrongly flags {fp/(fp+tn):.2%} of normal ones, precision {tp/max(tp+fp,1):.1%}")
# quantize
mx = max(abs(x) for x in w) or 1.0; scale = mx / 32767
q = [int(round(x / scale)) for x in w]
with open(out_p, "wb") as f:
    f.write(b"SVM1"); f.write(struct.pack("<if", BITS, scale)); f.write(struct.pack("<%dh" % len(q), *q))
wq = [x * scale for x in q]
drift = max(abs(score(wq, vec(feat(s), BITS)) - p) for _, p, s in T[:2000])
lines.append(f"largest score change from 16-bit storage (2000 test rows): {drift:.4f}")
open(rep_p, "w").write("\n".join(lines) + "\n"); print("\n".join(lines))
