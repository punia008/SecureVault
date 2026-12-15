"""Scores items with a trained model. usage: python3 -I try_model.py host|text MODEL.svm FILE (tsv label<TAB>item, or one item per line)"""
import sys, struct, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import host_features, text_features, vec, score
kind, mp, fp = sys.argv[1:4]
raw = open(mp, "rb").read(); assert raw[:4] == b"SVM1"
bits, scale = struct.unpack("<if", raw[4:12]); w = [x * scale for x in struct.unpack("<%dh" % (1 << bits), raw[12:])]
feat = host_features if kind == "host" else text_features
for line in open(fp, encoding="utf-8"):
    line = line.rstrip("\n")
    if not line: continue
    lab, tab, item = line.partition("\t")
    if not tab: lab, item = "?", line
    print(f"{score(w, vec(feat(item), bits)):.6f}  [{lab}] {item[:90]}")
