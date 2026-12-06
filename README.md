# Password Strength Analyser
The Cybersecurity Password Strength Analyzer is a Python-based, fully offline console application developed in partial fulfillment of the requirements for a university Python course. It evaluates user-supplied passwords on a 0-to-100 scale derived from five complexity dimensions: minimum length, uppercase letters, lowercase letters, digits, and special characters — combined with a length-weighted bonus that rewards longer passwords.

Beyond static rule checking, the application detects structural weaknesses including sequential character runs, keyboard-walk patterns (e.g. "qwerty"), repeated characters, and membership in a dictionary of commonly breached passwords. For each analysis, the tool calculates an entopy esimate in bits and estimates crack difficulty on a five-tier scale from Very Easy to Very Hard. 

Users can register accounts, log in, maintain a full per-session analysis history, generate cryptographically random compliant passwords, and export results as JSON and CSV reports.

The project is organised across three Python modules: models.py, core.py, and main.py. The architecture comprehensively demonstrates: abstract base classes, multi-level OOP inheritance, encapsulation, polymorphism, decorators, generators, recursion, lambda functions, list comprehensions, static and class methods, magic methods, and structured exception handling.

Testing confirms accurate classification across all strength levels, correct dictionary detection, reliable pattern recognition, and round-trip fidelity of JSON/CSV persistence. The application runs on any platform supporting Python 3.x — Windows, macOS, or Linux — without installation of additional packages.


## To Run:
```
git clone https://github.com/tanaydubey54/Password-Strength-Analyzer
cd Password-Strength-Analyzer
pip install -r requirements.txt
python main.py
```
After launching the program, the user is present a clean and intuitive command-line interface allowing them to navigate and use the program with the options to: register user, login, analyze password, generate password, view history, security report, search history, save data, load data or exit.



