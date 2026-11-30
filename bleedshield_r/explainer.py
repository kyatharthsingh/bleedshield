def build_explanation(finding):
    return {
        "line_no": finding["line_no"],
        "func": finding["func"],
        "code": finding["line"],
        "line": finding["line"],
        "problem": finding["problem"],
        "reason": finding["reason"],
        "fix": finding["fix"],
        "severity": finding.get("severity", "Medium"),
        "cwe": finding.get("cwe", ""),
        "summary": finding["func"] + " - Line " + str(finding["line_no"]) + " has a problem. " + finding["reason"]
    }

def explain_all(findings):
    return [build_explanation(f) for f in findings]