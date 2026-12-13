# SCAMSHIELD AI

#### Video Demo: <PASTE YOUR YOUTUBE VIDEO URL HERE>

#### Description:

ScamShield AI is a web-based cybersecurity application designed to help users identify potentially fraudulent or suspicious digital messages. The application analyzes user-submitted messages for common scam indicators such as phishing links, requests for sensitive information, OTP requests, financial pressure, urgency, suspicious URLs, and social engineering techniques.

The motivation for ScamShield AI comes from the increasing number of scams delivered through SMS, messaging applications, email, and other digital communication platforms. Many users may recognize that a message looks suspicious but may not understand exactly why it is dangerous. ScamShield AI attempts to make this analysis easier by converting multiple technical and behavioral indicators into an understandable risk score and security report.

The application is built using Python and Flask for the backend, SQLite for persistent data storage, HTML and Bootstrap for the user interface, and CSS and JavaScript for the frontend experience. The application also includes an AI analysis component that generates an understandable explanation of the detected threats and provides recommendations for staying safe.

The main page contains the Threat Analyzer. Users can paste a suspicious message into the text area and submit it for analysis. The backend processes the message through the detection engine. The detection engine searches for suspicious patterns and calculates a risk score between 0 and 100. Based on the score, the application classifies the message as LOW, MEDIUM, HIGH, or CRITICAL risk.

ScamShield AI also analyzes URLs contained in messages. It can identify potentially suspicious characteristics such as HTTP links, URL shorteners, IP addresses used as destinations, security-related words in URLs, and unusually complex domain structures. These indicators contribute to the overall risk assessment.

The application categorizes detected threats into security-related categories such as Phishing, Credential Theft, Banking Scam, Financial Scam, Job Scam, and Social Engineering. Multiple indicators can contribute to the same analysis, allowing the application to provide a more useful assessment than simply labeling a message as safe or unsafe.

The result page presents a visual security assessment containing the risk score, risk level, threat categories, detected indicators, analyzed message, and AI-generated security analysis. The cybersecurity-themed interface was designed to make the application resemble a simple threat-intelligence dashboard while remaining understandable to ordinary users.

ScamShield AI also uses SQLite to store previous analyses. The database contains information about analyzed messages, risk scores, risk levels, categories, AI analysis, and timestamps. A History Dashboard allows users to review previous analyses. Individual historical analyses can be opened through their own security report page.

The project contains several important files. `app.py` contains the Flask application, routes, database operations, and request handling. `helpers.py` contains the message and URL detection logic used to calculate risk scores and identify threats. `ai.py` contains the AI analysis functionality. The `templates` directory contains the HTML pages used by Flask, including `index.html`, `result.html`, `history.html`, and `report.html`. The `static` directory contains `styles.css` and `script.js`, which provide the application's cybersecurity-themed interface and frontend functionality. `scamshield.db` is the SQLite database used to store analysis records.

One important design decision was to use a numerical risk score instead of only displaying a binary safe/scam result. Scams can vary considerably in severity, so a score from 0 to 100 allows the application to communicate different levels of concern. Another design decision was to show the indicators that contributed to the result. This makes the application more transparent because users can understand why a message was considered suspicious.

ScamShield AI is intended as a risk-assessment and educational tool rather than a guarantee that a message is safe or malicious. Detection based on patterns cannot prove that a particular website, sender, or message is malicious. Users should still independently verify suspicious requests and avoid sharing passwords, OTPs, financial information, or sending money based solely on a message.

The project demonstrates concepts learned throughout CS50x, including Python programming, Flask web development, HTML, CSS, JavaScript, SQL, database design, functions, conditionals, loops, regular expressions, and interaction between a frontend and backend. It also demonstrates how these concepts can be combined to solve a practical cybersecurity problem.
