"""Features for SecureVault's on-device models. ScamModels.kt must compute exactly the same thing:
the unit test ScamModelsTest checks Kotlin against vectors this file writes."""
import math, re

def fnv1a(s: str) -> int:
    h = 0x811C9DC5
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h

def _grams(s, out, lo, hi, prefix):
    for n in range(lo, hi + 1):
        for i in range(len(s) - n + 1):
            out.append(prefix + s[i:i + n])

def host_features(host: str):
    h = host.strip().lower().rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    f = ["b"]
    _grams("^" + h + "$", f, 3, 5, "c:")
    labels = h.split(".")
    f.append("tld:" + labels[-1])
    f.append("nl:%d" % min(len(labels), 6))
    for t in re.split(r"[.\-]", h):
        if len(t) >= 3:
            f.append("w:" + t)
    f.append("len:%d" % min(len(h) // 8, 8))
    f.append("dig:%d" % min(sum(c.isdigit() for c in h), 5))
    f.append("hy:%d" % min(h.count("-"), 4))
    return f

_WORD = re.compile(r"[a-z]+|[ऀ-ॿ]+|[0-9]+")
_URL = re.compile(r"(?i)(https?://|www\.)\S+")

def text_features(text: str):
    t = text.strip()
    letters = [c for c in t if c.isalpha() and c.isascii()]
    upper = sum(c.isupper() for c in letters) / len(letters) if letters else 0.0
    has_url = _URL.search(t) is not None
    low = _URL.sub(" ulink ", t.lower())
    words = ["#" if w.isdigit() else w for w in _WORD.findall(low)]
    f = ["b"]
    for w in words:
        f.append("u:" + w)
    for a, b in zip(words, words[1:]):
        f.append("bg:" + a + " " + b)
    _grams(" ".join(words), f, 3, 5, "c:")
    if has_url: f.append("f:url")
    if re.search(r"(₹|\brs\.?\s?\d|\binr\b|rupees?)", t.lower()): f.append("f:money")
    f.append("ex:%d" % min(t.count("!"), 3))
    f.append("up:%d" % min(int(upper * 10), 10))
    f.append("ln:%d" % min(len(words) // 5, 10))
    return f

def vec(feats, bits):
    """Sparse vector {index: value}, each feature 1, scaled by 1/sqrt(count)."""
    m = (1 << bits) - 1
    v = {}
    for x in feats:
        i = fnv1a(x) & m
        v[i] = v.get(i, 0.0) + 1.0
    s = 1.0 / math.sqrt(len(feats))
    return {i: c * s for i, c in v.items()}

def score(w, v):
    z = sum(w[i] * x for i, x in v.items())
    z = max(-30.0, min(30.0, z))
    return 1.0 / (1.0 + math.exp(-z))
