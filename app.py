from flask import Flask, render_template, request, send_file, send_from_directory, jsonify
import re
import io
from fpdf import FPDF
import os
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, template_folder=os.path.join(BASE_DIR, 'templates'), static_folder=os.path.join(BASE_DIR, 'static'))
VULN_DB = {
    "strcpy": {"problem": "strcpy() copies without checking length. If source is bigger than destination, buffer overflows.", "reason": "strcpy does not know how much space is left in the destination. If the source is even slightly larger, it will overwrite the memory after the buffer.", "fix": "Use strncpy(dest, src, sizeof(dest)-1); and add dest[sizeof(dest)-1] = '\\0';", "severity": "High", "cwe": "CWE-121"},
    "strcat": {"problem": "strcat() appends without checking remaining space. It can overflow the destination buffer.", "reason": "strcat does not check how much space is left before appending.", "fix": "Use strncat(dest, src, sizeof(dest) - strlen(dest) - 1);", "severity": "High", "cwe": "CWE-121"},
    "gets": {"problem": "gets() has NO length limit. It is the most dangerous function in C and caused the Morris Worm (1988).", "reason": "gets() has no length limit at all. A user can type 10000 bytes into a 10 byte buffer.", "fix": "Use fgets(buffer, sizeof(buffer), stdin); instead of gets().", "severity": "Critical", "cwe": "CWE-242"},
    "sprintf": {"problem": "sprintf() does not check output size. Long formatted string can overflow the buffer.", "reason": "sprintf does not check the size while writing.", "fix": "Use snprintf(buffer, sizeof(buffer), format, ...);", "severity": "High", "cwe": "CWE-121"},
    "scanf": {"problem": "scanf() with %s has no limit. User can input unlimited characters and overflow the buffer.", "reason": "You did not give a width limit with %s.", "fix": "Use scanf(\"%49s\", buffer); - always give a width limit. Or use fgets().", "severity": "Medium", "cwe": "CWE-121"},
    "memcpy": {"problem": "memcpy() copies N bytes without checking if destination has that much space. If payload length is fake, it leaks memory (Heartbleed).", "reason": "memcpy copies exactly the number of bytes you tell it, without checking if the destination has that much space.", "fix": "Always check: if (length <= sizeof(dest)) memcpy(dest, src, length);", "severity": "Critical", "cwe": "CWE-125"},
    "alloca": {"problem": "alloca() allocates on stack without checking size. Large size can crash the program.", "reason": "alloca allocates memory on the stack, and the stack is very small.", "fix": "Use malloc() with size check, or use a fixed-size buffer.", "severity": "Medium", "cwe": "CWE-770"},
    "system": {"problem": "system() runs shell commands. If user input goes inside, attacker can run any command.", "reason": "If user input goes inside system(), the user can run their own command.", "fix": "Avoid system(). Use execv() with fixed arguments, never pass user input directly.", "severity": "Critical", "cwe": "CWE-78"}
}
def get_score_and_verdict(findings):
    if not findings:
        return 100, "SAFE"
    severities = [f.get("severity", "Medium") for f in findings]
    if "Critical" in severities:
        return 10, "CRITICAL - VULNERABLE"
    if "High" in severities:
        return 25, "VULNERABLE"
    return 60, "VULNERABLE"
def check_code(code):
    lines = code.split('\n')
    findings = []
    for i, line in enumerate(lines, start=1):
        line_lower = line.lower()
        if "heartbeat" in line_lower or "dtls1_process_heartbeat" in line_lower or "ssl3_read_bytes" in line_lower:
            findings.append({"line_no": i, "line": line.strip(), "func": "Heartbleed - Heartbeat", "problem": "Heartbeat handler without length validation. Attacker can claim large payload and read server memory (CVE-2014-0160).", "reason": "This is the same Heartbeat code from where Heartbleed came. You sent the data without checking payload_length.", "fix": "Check: if (payload_length > actual_data_length) return error; Only then do memcpy.", "severity": "Critical", "cwe": "CVE-2014-0160"})
        if "memcpy" in line_lower and "payload" in line_lower:
            findings.append({"line_no": i, "line": line.strip(), "func": "Heartbleed - memcpy + payload", "problem": "memcpy() with attacker-controlled payload length. This is exactly how Heartbleed leaked 64KB memory.", "reason": "payload_length is controlled by the attacker and you did not validate it.", "fix": "Validate length first: if (payload_length <= sizeof(buffer)) memcpy(buffer, payload, payload_length);", "severity": "Critical", "cwe": "CVE-2014-0160"})
        for func, info in VULN_DB.items():
            if re.search(r'\b' + func + r'\s*\(', line_lower):
                if func == "memcpy" and "payload" in line_lower:
                    continue
                findings.append({"line_no": i, "line": line.strip(), "func": func, "problem": info["problem"], "reason": info["reason"], "fix": info["fix"], "severity": info["severity"], "cwe": info["cwe"]})
    if findings:
        return "Vulnerable", findings
    else:
        return "Safe", []
def ml_predict(code):
    patterns = {"strcpy": 35, "gets(": 35, "sprintf": 25, "strcat": 20, "scanf": 15, "memcpy": 30, "system(": 30}
    safe = ["strncpy", "snprintf", "fgets", "strncat", "sizeof"]
    results = []
    for i, line in enumerate(code.split("\n"), start=1):
        low = line.lower()
        score = 0
        hits = []
        for pat, w in patterns.items():
            if pat in low:
                score += w
                hits.append(pat)
        if any(s in low for s in safe):
            score = max(0, score - 25)
        if score >= 30:
            prob = min(0.99, score / 100 + 0.30)
            results.append({"line": i, "ml_prob": round(float(prob), 2), "note": "Pattern scoring flagged this line: " + ", ".join(hits)})
    return results
def robustness_test(code):
    orig = len(check_code(code)[1])
    if orig == 0:
        return {"original": 0, "after_rename": 0, "after_comment_remove": 0, "after_dead_code": 0, "robustness_score": 100}
    code1 = code.replace("payload_length", "len1").replace("payload", "p1").replace("buffer", "b1")
    m1 = len(check_code(code1)[1])
    code2 = re.sub(r"//.*", "", code)
    m2 = len(check_code(code2)[1])
    code3 = code + "\nint unused_xyz = 0;\n"
    m3 = len(check_code(code3)[1])
    passed = sum([1 for x in [m1, m2, m3] if x >= orig])
    score = int((passed / 3) * 100)
    return {"original": orig, "after_rename": m1, "after_comment_remove": m2, "after_dead_code": m3, "robustness_score": score}
def auto_fix_code(code, lang="c"):
    fixed = code
    if lang == "python":
        fixed = fixed.replace("eval(", "ast.literal_eval(").replace("exec(", "# FIX: Do not use exec()\n# exec(").replace("pickle.load(", "json.load(").replace("os.system(", "subprocess.run([").replace("random.random()", "secrets.token_hex(16)").replace("hashlib.md5", "hashlib.sha256").replace("shell=True", "shell=False")
        if "ast.literal_eval" in fixed and "import ast" not in fixed:
            fixed = "import ast, json, secrets, subprocess, hashlib\n" + fixed
    elif lang == "java":
        fixed = fixed.replace("Runtime.getRuntime().exec", "// FIX: Use ProcessBuilder with fixed args\n// Runtime.getRuntime().exec").replace("createStatement()", "prepareStatement()").replace("Math.random()", "new java.security.SecureRandom().nextDouble()").replace("MD5", "SHA-256")
    elif lang == "html":
        fixed = fixed.replace(".innerHTML", ".textContent").replace("outerHTML", "textContent").replace("eval(", "JSON.parse(").replace("document.write", "// FIX: Use textContent\n// document.write").replace("javascript:", "https://")
    elif lang == "cpp":
        fixed = fixed.replace("strcpy(", "strncpy(").replace("gets(", "std::getline(").replace("sprintf(", "snprintf(").replace("strcat(", "strncat(").replace("cin >>", "// FIX: Use std::getline()\n// cin >>")
    else:
        fixed = re.sub(r'\bstrcpy\s*\(\s*([^,()]+?)\s*,\s*([^()]+?)\s*\)\s*;',
                       r"strncpy(\1, \2, sizeof(\1)-1); \1[sizeof(\1)-1] = '\\0';", fixed)
        fixed = re.sub(r'\bstrcat\s*\(\s*([^,()]+?)\s*,\s*([^()]+?)\s*\)\s*;',
                       r'strncat(\1, \2, sizeof(\1) - strlen(\1) - 1);', fixed)
        fixed = re.sub(r'\bgets\s*\(\s*([^()]+?)\s*\)\s*;',
                       r'fgets(\1, sizeof(\1), stdin);', fixed)
        fixed = re.sub(r'\bsprintf\s*\(\s*([^,()]+?)\s*,\s*',
                       r'snprintf(\1, sizeof(\1), ', fixed)
        fixed = fixed.replace('scanf("%s"', 'scanf("%49s"')
        if "memcpy(" in fixed and "if (" not in fixed:
            fixed = fixed.replace("memcpy(", "/* CHECK: if (length <= sizeof(dest)) */ memcpy(")
    return fixed
def clean_text(text):
    if text is None:
        return ""
    text = str(text)
    text = text.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    text = text.replace("—", "-").replace("–", "-").replace("•", "-").replace("✅", "[OK]").replace("❌", "[X]")
    return text.encode("latin-1", "ignore").decode("latin-1")
def make_pdf(code, result, findings):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_fill_color(10, 25, 49)
    pdf.rect(0, 0, 210, 45, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 22)
    pdf.cell(0, 12, "BleedShield", new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(255, 193, 217)
    pdf.cell(0, 7, "C Code Security Report  |  Heartbleed & Buffer Overflow", new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.ln(20)
    pdf.set_text_color(10, 25, 49)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, f"Result: {clean_text(result)}", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 7, f"Total Issues Found: {len(findings)}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 7, "GitHub: github.com/kyatharthsingh/bleedshield", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 7, "WhatsApp Pro Order: +91 79916 37905", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)
    if result == "Vulnerable":
        for f in findings:
            pdf.set_fill_color(255, 251, 235)
            pdf.set_font("Helvetica", "B", 11)
            pdf.cell(0, 8, clean_text(f"LINE {f['line_no']} - {f['func']} [{f.get('severity','')}]"), new_x="LMARGIN", new_y="NEXT", fill=True)
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(0, 6, clean_text(f"Code: {f['line']}"))
            pdf.multi_cell(0, 6, clean_text(f"Problem: {f['problem']}"))
            pdf.multi_cell(0, 6, clean_text(f"Reason: {f.get('reason','')}"))
            pdf.multi_cell(0, 6, clean_text(f"Fix: {f['fix']}"))
            pdf.ln(3)
    else:
        pdf.set_fill_color(236, 253, 245)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 10, "No vulnerable lines found. Your code looks safe!", new_x="LMARGIN", new_y="NEXT", fill=True)
    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Scanned Code:", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Courier", "", 9)
    pdf.multi_cell(0, 5, clean_text(code[:4000]))
    pdf.ln(10)
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(0, 6, "Made by BleedShield - Allahabad, India | github.com/kyatharthsingh/bleedshield", align="C")
    out = io.BytesIO(bytes(pdf.output()))
    out.seek(0)
    return out
@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    source = ""
    code = ""
    findings = []
    ml_hits = []
    robustness = None
    score = 0
    verdict = "SAFE"
    if request.method == "POST":
        if request.form.get("code"):
            code = request.form.get("code")
            result, findings = check_code(code)
            ml_hits = ml_predict(code)
            robustness = robustness_test(code)
            score, verdict = get_score_and_verdict(findings)
            source = "Pasted Code"
        elif "c_file" in request.files and request.files["c_file"].filename != "":
            f = request.files["c_file"]
            try:
                code = f.read().decode("utf-8", errors="ignore")
            except:
                code = ""
            result, findings = check_code(code)
            ml_hits = ml_predict(code)
            robustness = robustness_test(code)
            score, verdict = get_score_and_verdict(findings)
            source = f"File: {f.filename}"
        elif "pdf_file" in request.files and request.files["pdf_file"].filename != "":
            f = request.files["pdf_file"]
            source = f"PDF: {f.filename}"
            try:
                import PyPDF2
                reader = PyPDF2.PdfReader(f)
                text = ""
                for page in reader.pages:
                    text += page.extract_text() or ""
                code = text[:5000]
                result, findings = check_code(text)
                ml_hits = ml_predict(text)
                robustness = robustness_test(text)
                score, verdict = get_score_and_verdict(findings)
            except:
                result = "Vulnerable"
                findings = [{"line_no": "-", "line": "PDF Upload", "func": "Manual Review", "problem": "PDF uploaded - manual review needed.", "reason": "Code could not be extracted correctly from PDF, so manual review is required.", "fix": "Review PDF content manually.", "severity": "Medium", "cwe": ""}]
                score, verdict = get_score_and_verdict(findings)
    return render_template("index.html", result=result, source=source, code=code, findings=findings, ml_hits=ml_hits, robustness=robustness, score=score, verdict=verdict)
@app.route("/auto-fix", methods=["POST"])
def auto_fix():
    code = request.form.get("code", "")
    lang = request.form.get("lang", "c")
    fixed = auto_fix_code(code, lang)
    return jsonify({"original": code, "fixed": fixed, "lang": lang})
@app.route("/download-pdf", methods=["POST"])
def download_pdf():
    code = request.form.get("code", "")
    result, findings = check_code(code)
    pdf_file = make_pdf(code, result, findings)
    return send_file(pdf_file, mimetype="application/pdf", as_attachment=True, download_name="BleedShield-Report.pdf")
@app.route('/v2')
def v2():
    return send_from_directory(os.path.join(BASE_DIR, 'v2'), 'index.html')
if __name__ == "__main__":
    app.run(debug=True)
