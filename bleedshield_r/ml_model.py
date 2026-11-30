PATTERNS = {
    "strcpy": 35,
    "gets(": 35,
    "sprintf": 25,
    "strcat": 20,
    "scanf": 15,
    "memcpy": 30,
    "system(": 30
}

SAFE_PATTERNS = ["strncpy", "snprintf", "fgets", "strncat", "sizeof"]

def ml_predict(code):
    results = []
    for i, line in enumerate(code.split("\n"), start=1):
        low = line.lower()
        score = 0
        hits = []
        for pat, w in PATTERNS.items():
            if pat in low:
                score += w
                hits.append(pat)
        if any(s in low for s in SAFE_PATTERNS):
            score = max(0, score - 25)
        if score >= 30:
            prob = min(0.99, score / 100 + 0.30)
            results.append({
                "line": i,
                "ml_prob": round(float(prob), 2),
                "note": "ML found this line suspicious: " + ", ".join(hits)
            })
    return results

def ml_score(code):
    hits = ml_predict(code)
    if not hits:
        return 0
    return max(h["ml_prob"] for h in hits)