"""Builds host training/test sets. Split by site (registered name), so no site is in both.
usage: python3 -I prepare_hosts.py PHISH.txt BENIGN.txt OUTDIR"""
import sys, random
phish_p, benign_p, out = sys.argv[1:4]
random.seed(11)
SECOND = {"co", "com", "net", "org", "gov", "ac", "edu", "nic", "res", "gen", "firm", "ind", "bank"}
def site(h):
    p = h.split(".")
    return ".".join(p[-3:]) if len(p) >= 3 and p[-2] in SECOND else ".".join(p[-2:])
def clean(h):
    h = h.strip().lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h
ok = lambda h: h and "." in h and " " not in h and not h.replace(".", "").isdigit()
phish = {clean(x) for x in open(phish_p, encoding="utf-8", errors="ignore")}; phish = {h for h in phish if ok(h)}
benign = {clean(x) for x in open(benign_p, encoding="utf-8", errors="ignore")}; benign = {h for h in benign if ok(h)} - phish
phish_sites = {site(h) for h in phish}
benign = {h for h in benign if site(h) not in phish_sites}
phish = random.sample(sorted(phish), min(160000, len(phish)))
# Real sites are often visited through a subdomain (m., mail., login...): show the model that too,
# so "has a subdomain" alone doesn't look like a scam.
SUBS = ["m", "mail", "login", "accounts", "app", "api", "secure", "my", "shop", "blog", "cdn", "news", "support", "help", "web", "static", "auth", "pay", "en", "in"]
rows = [(1, h) for h in phish] + [(0, h) for h in benign]
rows += [(0, random.choice(SUBS) + "." + h) for h in random.sample(sorted(benign), len(benign) // 2)]
test_sites = {s for s in {site(h) for _, h in rows} if random.random() < 0.15}
tr = open(out + "/hosts_train.tsv", "w"); te = open(out + "/hosts_test.tsv", "w")
n = [0, 0]
for l, h in rows:
    t = site(h) in test_sites; (te if t else tr).write(f"{l}\t{h}\n"); n[t] += 1
print("train", n[0], "test", n[1])
