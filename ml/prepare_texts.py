"""Builds message training/test sets: the public SMS Spam Collection plus ml/data/india_messages.tsv.
A quarter of each is kept aside for testing. usage: python3 -I prepare_texts.py SMSSpamCollection INDIA.tsv OUTDIR"""
import sys, random
sms_p, india_p, out = sys.argv[1:4]
random.seed(5)
sms = []
for line in open(sms_p, encoding="utf-8", errors="ignore"):
    lab, _, t = line.rstrip("\n").partition("\t")
    if t: sms.append((1 if lab == "spam" else 0, t))
india = []
for line in open(india_p, encoding="utf-8"):
    lab, _, t = line.rstrip("\n").partition("\t")
    if t: india.append((int(lab), t))
def split(rows, frac):
    rows = rows[:]; random.shuffle(rows); k = int(len(rows) * frac); return rows[k:], rows[:k]
a, at = split(sms, 0.2); b, bt = split(india, 0.25)
w = lambda p, rows: open(p, "w", encoding="utf-8").writelines(f"{l}\t{t.replace(chr(9), ' ')}\n" for l, t in rows)
w(out + "/texts_train.tsv", a + b); w(out + "/texts_test.tsv", at); w(out + "/texts_test_india.tsv", bt)
print(len(a) + len(b), "train,", len(at), "public test,", len(bt), "India test")
