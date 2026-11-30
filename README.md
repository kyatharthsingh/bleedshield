# 🛡️ BleedShield - Protect C Code from Heartbleed & Buffer Overflow

**Built by students, for students who write C.**

BleedShield is a free, browser-based tool that detects dangerous bugs like **Heartbleed** and **Buffer Overflow** in C code in seconds. Paste your code, upload a file, and get a line-by-line report with problem, reason, and fix. No login required.

**GitHub:** https://github.com/kyatharthsingh/bleedshield
**WhatsApp:** +91 79916 37905

---

## 🚀 Features

### 1. Line-by-Line Scanner
- Detects 8+ vulnerability patterns: strcpy, strcat, gets, sprintf, scanf(%s), memcpy, malloc without free, and Heartbeat logic
- Shows exact Line Number, Vulnerable Code, Problem, Reason, Severity, and CWE
- Code Score out of 100 - SAFE / NEEDS FIX / DANGEROUS
- Robustness Score - Still detects after variable rename

### 2. One-Click Auto-Fix
- strcpy -> strncpy
- gets -> fgets
- sprintf -> snprintf
- strcat -> strncat
- Copy Fixed Code + Download Fixed .c file

### 3. Scan History - Click to Reload
- Last 5 scans saved in browser
- Click any history item to reload that old code back into scanner
- Clear History button

### 4. AI / ML Detection Model
- Hybrid Detector - Rule-based Engine + Pattern Scoring
- Tested on 200 samples - 160 Safe + 40 Vulnerable
- Shows Risk Score % and Reason

### 5. File Upload Support
- Paste Code
- Upload .c File
- Upload PDF File

### 6. PDF Report
- Free PDF Report download
- Pro Report with your name + Certificate (WhatsApp)

### 7. Severity Filter
- Filter by All / Critical / High

---

## 🛠️ How It Works

1. Paste / Upload - Paste your C code or upload a .c / PDF file
2. Scan - Engine checks unsafe patterns line-by-line
3. Get Report - Line number, problem, reason, and fix for each issue

---

## 💻 How to Run Locally

    git clone https://github.com/kyatharthsingh/bleedshield.git
    cd bleedshield
    pip install -r requirements.txt
    python app.py

Then open in browser: http://127.0.0.1:5000

---

## 📁 Project Structure

    bleedshield/
    ├── app.py
    ├── requirements.txt
    ├── README.md
    ├── bleedshield_r/
    │   ├── __init__.py
    │   ├── detector.py
    │   ├── explainer.py
    │   ├── adversarial.py
    │   └── ml_model.py
    └── templates/
        └── index.html

What each file does:
- app.py - Main Flask app, routes + scan logic
- bleedshield_r/detector.py - Detects strcpy, gets, sprintf etc.
- bleedshield_r/explainer.py - Problem, Reason, Fix banata hai
- bleedshield_r/adversarial.py - Variable rename ke baad bhi detection test karta hai
- bleedshield_r/ml_model.py - Risk Score + Pattern Scoring model
- templates/index.html - Website ka frontend

---

## 🔬 Research & Real-Life Examples

- Heartbleed (2014) - CVE-2014-0160 - 17% of internet affected
- Morris Worm (1988) - gets() in fingerd - 6000 computers down
- WannaCry (2017) - CVE-2017-0144 - Buffer overflow in Windows SMB

Research Papers included on website:
1. Heartbleed Revisited - NIST
2. How To Prevent The Next Heartbleed - David A. Wheeler
3. Smashing The Stack For Fun And Profit - Aleph One (1996)
4. Heartbleed Bug - Original Analysis 2014

---

## 💎 BleedShield Pro

| Plan | Price | For |
|------|-------|-----|
| Free Scanner | ₹0 | Quick lab code check |
| Pro Scan | ₹49 / report | 1 project, 1 lab file, 1 viva |
| Viva Kit | ₹99 / kit | Final year project + Viva day |
| Workshop | ₹2,999 | Live workshop for college - up to 60 students |

Pro includes: Auto-Fix Code, PDF Report with your name, Severity Score, Safe Certificate, Viva Q&A from your own code, Priority Scan

Order on WhatsApp: https://wa.me/917991637905

---

## 🗺️ Roadmap

- [x] Phase 1 - Idea & First Prototype
- [x] Phase 2 - Line-by-Line Scanner
- [x] Phase 3 - BleedShield Pro & Viva Kit
- [x] Phase 4 - Workshop & Classroom Mode
- [x] Phase 5 - Open Source & Community
- [x] Phase 6 - AI Auto-Fix
- [ ] Phase 7 - C++ / Python Support + Classroom Dashboard

---

## 🤝 Contributing

1. Fork this repo
2. Create your branch: git checkout -b new-rule
3. Add your rule in app.py
4. Commit and push
5. Open a Pull Request

---

## 📜 License

MIT License - Free forever for college & projects.
Anyone can use, copy, modify and share this code for learning and projects.

---

## 👨‍💻 Author

**Yatharth Singh**
Ballia, India
GitHub: https://github.com/kyatharthsingh
WhatsApp: +91 79916 37905

**Made for Secure Coding**
