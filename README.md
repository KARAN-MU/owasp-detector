\# 🔍 OWASP Injection Detector – Syntax + Semantic Analysis



A professional Python CLI tool that detects \*\*OWASP A03: Injection\*\* vulnerabilities using a \*\*dual-layer detection approach\*\*.



---



\## 🎯 What This Tool Does



\- \*\*Syntax Analysis\*\*

&nbsp; - Regex \& keyword detection (`SELECT`, `UNION`, `eval`, `system`)

&nbsp; - Fast but \*\*low/medium confidence\*\*



\- \*\*Semantic Analysis\*\*

&nbsp; - AST-based data flow tracking

&nbsp; - Detects `input()` flowing into execution functions

&nbsp; - \*\*High confidence\*\*



---



\## 🧪 Live Demo Output





🔍 SYNTAX ANALYSIS (Pattern Matching):

&nbsp; Line 3: \[SYSTEM] os.system("cat " + filename)...

&nbsp;   Confidence: MEDIUM

&nbsp; Line 2: \[EVAL] eval(user\_code)...

&nbsp;   Confidence: MEDIUM

&nbsp; Line 2: \[SQL\_SELECT] cursor.execute("SELECT \* FROM users WHER...

&nbsp;   Confidence: LOW

&nbsp; Line 1: \[SQL\_SELECT] query = "SELECT \* FROM admin UNION SELEC...

&nbsp;   Confidence: LOW

&nbsp; Line 1: \[SQL\_UNION] query = "SELECT \* FROM admin UNION SELEC...

&nbsp;   Confidence: LOW

&nbsp; Line 2: \[EVAL] danger = eval("print('test')")...

&nbsp;   Confidence: MEDIUM



🧠 SEMANTIC ANALYSIS (Understanding):

&nbsp; Line 3: \[COMMAND\_INJECTION]

&nbsp;   User input 'filename' may reach command execution

&nbsp;   Data Flow: filename:2 → system:3

&nbsp;   Confidence: HIGH

&nbsp; Line 2: \[CODE\_INJECTION]

&nbsp;   User input 'user\_code' may reach code execution

&nbsp;   Data Flow: user\_code:1 → eval:2

&nbsp;   Confidence: HIGH

&nbsp; Line 2: \[SQL\_INJECTION]

&nbsp;   User input 'username' may reach sql execution

&nbsp;   Data Flow: username:1 → execute:2

&nbsp;   Confidence: HIGH



============================================================

📊 SUMMARY: 9 findings

&nbsp; Syntax: 6 (pattern matching)

&nbsp; Semantic: 3 (data flow understanding)

============================================================

---



\## 🚀 Quick Start



```bash

git clone https://github.com/KARAN-MU/owasp-detector

cd owasp-detector

python scanner.py test\_vulns/



