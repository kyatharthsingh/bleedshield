import re

VULN_DB = {
    "strcpy": {
        "problem": "strcpy() copies without checking length. If source is bigger than destination, buffer overflows.",
        "reason": "strcpy does not know how much space is left in the destination. If the source is even slightly larger, it will overwrite the memory after the buffer. This lets an attacker take control of the program.",
        "fix": "Use strncpy(dest, src, sizeof(dest)-1); and add dest[sizeof(dest)-1] = '\\0';",
        "severity": "High",
        "cwe": "CWE-121"
    },
    "strcat": {
        "problem": "strcat() appends without checking remaining space. It can overflow the destination buffer.",
        "reason": "strcat does not check how much space is left before appending. Repeated appends will fill the buffer and overflow it.",
        "fix": "Use strncat(dest, src, sizeof(dest) - strlen(dest) - 1);",
        "severity": "High",
        "cwe": "CWE-121"
    },
    "gets": {
        "problem": "gets() has NO length limit. It is the most dangerous function in C and caused the Morris Worm (1988).",
        "reason": "gets() has no length limit at all. A user can type 10000 bytes into a 10 byte buffer. This is how the Morris Worm in 1988 spread.",
        "fix": "Use fgets(buffer, sizeof(buffer), stdin); instead of gets().",
        "severity": "Critical",
        "cwe": "CWE-242"
    },
    "sprintf": {
        "problem": "sprintf() does not check output size. Long formatted string can overflow the buffer.",
        "reason": "sprintf does not check the size while writing. If the formatted string becomes longer than the buffer, the buffer will overflow.",
        "fix": "Use snprintf(buffer, sizeof(buffer), format, ...);",
        "severity": "High",
        "cwe": "CWE-121"
    },
    "scanf": {
        "problem": "scanf() with %s has no limit. User can input unlimited characters and overflow the buffer.",
        "reason": "You did not give a width limit with %s. The user can type as much as they want, and the buffer will overflow.",
        "fix": "Use scanf(\"%49s\", buffer); - always give a width limit. Or use fgets().",
        "severity": "Medium",
        "cwe": "CWE-121"
    },
    "memcpy": {
        "problem": "memcpy() copies N bytes without checking if destination has that much space. If payload length is fake, it leaks memory (Heartbleed).",
        "reason": "memcpy copies exactly the number of bytes you tell it, without checking if the destination has that much space. If the length is fake or too large, it can cause memory leak or overflow. Heartbleed happened because of this.",
        "fix": "Always check: if (length <= sizeof(dest)) memcpy(dest, src, length);",
        "severity": "Critical",
        "cwe": "CWE-125"
    },
    "alloca": {
        "problem": "alloca() allocates on stack without checking size. Large size can crash the program.",
        "reason": "alloca allocates memory on the stack, and the stack is very small. If a large size is requested, the program will crash directly.",
        "fix": "Use malloc() with size check, or use a fixed-size buffer.",
        "severity": "Medium",
        "cwe": "CWE-770"
    },
    "system": {
        "problem": "system() runs shell commands. If user input goes inside, attacker can run any command.",
        "reason": "If user input goes inside system(), the user can run their own command. That means they can run anything on your server.",
        "fix": "Avoid system(). Use execv() with fixed arguments, never pass user input directly.",
        "severity": "Critical",
        "cwe": "CWE-78"
    }
}

def scan_code(code):
    lines = code.split("\n")
    findings = []
    for i, line in enumerate(lines, start=1):
        line_lower = line.lower()
        if "heartbeat" in line_lower or "dtls1_process_heartbeat" in line_lower or "ssl3_read_bytes" in line_lower:
            findings.append({
                "line_no": i,
                "line": line.strip(),
                "func": "Heartbleed - Heartbeat",
                "problem": "Heartbeat handler without length validation. Attacker can claim large payload and read server memory (CVE-2014-0160).",
                "reason": "This is the same Heartbeat code from where Heartbleed came. You sent the data without checking payload_length. An attacker can send 10 bytes and ask for 64KB, and the server will return its own memory, which may contain passwords or keys.",
                "fix": "Check: if (payload_length > actual_data_length) return error; Only then do memcpy.",
                "severity": "Critical",
                "cwe": "CVE-2014-0160"
            })
        if "memcpy" in line_lower and "payload" in line_lower:
            findings.append({
                "line_no": i,
                "line": line.strip(),
                "func": "Heartbleed - memcpy + payload",
                "problem": "memcpy() with attacker-controlled payload length. This is exactly how Heartbleed leaked 64KB memory.",
                "reason": "This line is exactly like Heartbleed. payload_length is controlled by the attacker and you did not validate it. The attacker can send a large length and leak your server memory.",
                "fix": "Validate length first: if (payload_length <= sizeof(buffer)) memcpy(buffer, payload, payload_length);",
                "severity": "Critical",
                "cwe": "CVE-2014-0160"
            })
        for func, info in VULN_DB.items():
            if re.search(r"\b" + func + r"\s*\(", line_lower):
                if func == "memcpy" and "payload" in line_lower:
                    continue
                findings.append({
                    "line_no": i,
                    "line": line.strip(),
                    "func": func,
                    "problem": info["problem"],
                    "reason": info["reason"],
                    "fix": info["fix"],
                    "severity": info["severity"],
                    "cwe": info["cwe"]
                })
    return findings

def check_code(code):
    findings = scan_code(code)
    if findings:
        return "Vulnerable", findings
    return "Safe", []

def risk_score(findings):
    if not findings:
        return 0
    weights = {"Critical": 100, "High": 85, "Medium": 60}
    return max(weights.get(f.get("severity", "Medium"), 60) for f in findings)