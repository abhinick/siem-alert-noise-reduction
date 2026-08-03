# 🛡️ SIEM Alert Noise Reduction & Detection Platform

A Python-based Security Information and Event Management (SIEM) project designed to detect common cybersecurity attack patterns, assign risk scores, reduce false-positive alerts, and provide a SOC-style monitoring dashboard for security analysts.

The project analyzes simulated security logs and identifies suspicious authentication and endpoint activity using configurable detection rules.

---

## 📌 Project Overview

Security teams can receive thousands of security events every day. A major challenge for SOC analysts is distinguishing genuine threats from legitimate activity.

This project demonstrates a simplified SIEM detection pipeline:

```text
Security Logs
      ↓
Log Analysis
      ↓
Detection Rules
      ↓
Risk Scoring
      ↓
False-Positive Filtering
      ↓
Security Alerts
      ↓
SOC Dashboard
      ↓
Incident Investigation

🚀 Features
🔍 Security Detection

The detection engine identifies:

Brute Force attacks
Password Spraying
After-Hours Login
Suspicious PowerShell execution
Privilege Escalation
Suspicious Processes / Malware indicators
🎯 False-Positive Reduction

The system attempts to reduce unnecessary alerts by considering:

Trusted IP addresses
Known administrator accounts
Approved administrative activity
Alert deduplication
Risk scoring

📊 Risk Scoring
Each detected event receives a risk score between 0 and 100.
| Risk Score | Severity |
| ---------- | -------- |
| 0–39       | LOW      |
| 40–59      | MEDIUM   |
| 60–79      | HIGH     |
| 80–100     | CRITICAL |

🚨 Attack Detection Scenarios
1. Brute Force

Detects repeated failed login attempts against the same account.

Example detection logic:
5+ failed login attempts
within a 5-minute window

Example:

User: john
Source IP: 185.44.21.10
Failed Attempts: 8
Risk Score: 90
Severity: CRITICAL

Rule:

BRUTE-001
2. Password Spraying

Detects a single source IP attempting authentication against multiple accounts.

Example:

Source IP: 45.91.8.14

Accounts targeted:
john
priya
rahul
admin
finance
sales

Rule:

SPRAY-001

Risk Score:

85

Severity:

HIGH
3. After-Hours Login

Detects successful authentication outside normal business hours.

Current simulated business-hour window:

08:00 – 20:00

Example:

User: rahul
Time: 02:45
Source IP: 91.203.44.7

Rule:

AUTH-002

Severity:

MEDIUM
4. Suspicious PowerShell

Detects potentially suspicious PowerShell activity.

Example:

EncodedCommand / hidden PowerShell execution

Rule:

PS-001

Risk Score:

80

Severity:

HIGH
5. Privilege Escalation

Detects suspicious changes to user privileges.

Example:

User added to local Administrators group

Rule:

PRIV-001

Risk Score:

95

Severity:

CRITICAL

6. Suspicious Process

Detects potentially malicious processes or executables.

Example:

unknown.exe launched from temporary directory

Rule:

MAL-001

Risk Score:

85

Severity:

HIGH

🧠 Detection Rules
| Rule ID   | Detection                               | Severity        |
| --------- | --------------------------------------- | --------------- |
| BRUTE-001 | Multiple failed logins within 5 minutes | High / Critical |
| SPRAY-001 | Multiple accounts targeted from one IP  | High            |
| AUTH-002  | Successful login outside business hours | Medium          |
| PS-001    | Suspicious PowerShell execution         | High            |
| PRIV-001  | Privilege escalation                    | Critical        |
| MAL-001   | Suspicious process execution            | High            |

🎯 False-Positive Reduction

One of the main goals of this project is to reduce alert fatigue.

For example, repeated failed authentication from a known administrator account and trusted internal IP may represent legitimate maintenance activity rather than an external attack.

The detection engine therefore considers:

Trusted IP
     +
Known Admin Account
     +
Expected Activity
     ↓
Lower Risk

Example:

User: admin
Source IP: 10.0.0.5

Classification:
Expected/Admin Activity

Severity:
LOW

Risk Score:
0

This prevents legitimate administrative activity from being treated as a critical security incident.

📊 SOC Dashboard

The project includes a Streamlit-based SOC dashboard.

The dashboard provides:

Total security events
Total alerts
Critical alerts
High-severity alerts
Expected activity
Attack-type visualization
Severity distribution
Risk-score visualization
Active investigations
Alert filtering
Detection rule overview
MITRE ATT&CK mapping
Incident management
🚨 Incident Management

Detected incidents can be assigned a basic investigation status:

🆕 NEW
    ↓
🔍 INVESTIGATING
    ↓
✅ RESOLVED
NEW

The alert has been detected but has not yet been investigated.

INVESTIGATING

A security analyst is reviewing the incident.

RESOLVED

The incident has been investigated and closed.

🎯 MITRE ATT&CK Mapping

The detection rules are mapped to relevant MITRE ATT&CK techniques.
| Detection            | Technique | Tactic               |
| -------------------- | --------- | -------------------- |
| Brute Force          | T1110     | Credential Access    |
| Password Spraying    | T1110.003 | Credential Access    |
| After-Hours Login    | T1078     | Defense Evasion      |
| PowerShell           | T1059.001 | Execution            |
| Privilege Escalation | T1068     | Privilege Escalation |
| Suspicious Process   | T1059     | Execution            |
MITRE ATT&CK mappings are used as a simplified educational representation of the detection scenarios.

🏗️ Project Architecture
                    ┌─────────────────────┐
                    │   Security Logs     │
                    │ security_logs.csv   │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Detection Engine    │
                    │ detection_engine.py  │
                    └──────────┬──────────┘
                               │
                 ┌─────────────┴─────────────┐
                 │                           │
                 ▼                           ▼
        ┌─────────────────┐         ┌─────────────────┐
        │ Detection Rules │         │ False Positive  │
        │                 │         │ Filtering       │
        └────────┬────────┘         └────────┬────────┘
                 │                           │
                 └─────────────┬─────────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Risk Scoring        │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Security Alerts     │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Streamlit SOC       │
                    │ Dashboard           │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │ Incident Workflow   │
                    │ NEW → INVESTIGATING │
                    │ → RESOLVED          │
                    └─────────────────────┘

📁 Project Structure
siem-alert-noise-reduction/
│
├── app.py
│   └── Streamlit SOC dashboard
│
├── detection_engine.py
│   └── Detection rules and risk scoring
│
├── generate_logs.py
│   └── Generates simulated security events
│
├── security_logs.csv
│   └── Simulated security log dataset
│
├── requirements.txt
│   └── Python dependencies
│
├── README.md
│   └── Project documentation
│
└── .gitignore
    └── Git ignored files

💻 Technologies Used
Programming
Python 3
Pandas
Dashboard
Streamlit
Data
CSV
Simulated security logs
Security Concepts
SIEM
SOC Operations
Detection Engineering
Alert Triage
Risk Scoring
False-Positive Reduction
Authentication Monitoring
Endpoint Monitoring
MITRE ATT&CK
Version Control
Git
GitHub
⚙️ Installation
1. Clone the repository
git clone https://github.com/abhinick/siem-alert-noise-reduction.git

Move into the project directory:

cd siem-alert-noise-reduction
2. Verify Python

Check your Python version:

python --version

The project was developed and tested using Python 3.x.

3. Install dependencies

Run:

python -m pip install -r requirements.txt
▶️ Running the Project
Option 1 — Run the Detection Engine

Run:

python detection_engine.py

Example output:

===================================
 SIEM ALERT DETECTION ENGINE
===================================

Total log events: 325
Total alerts: 7

The engine will display detected alerts and their:

Rule ID
Username
Source IP
Attack type
Classification
Severity
Risk score
Detection reason
Option 2 — Generate Security Logs

To generate a fresh simulated dataset:

python generate_logs.py

This updates:

security_logs.csv

Then run:

python detection_engine.py
Option 3 — Launch the SOC Dashboard

Run:

python -m streamlit run app.py

Streamlit will provide a local URL, usually:

http://localhost:8501

Open that address in your browser.

📊 Example Detection Results

Example simulated output:

Total log events: 325
Total alerts: 7

Detected incidents:

BRUTE-001
Potential Brute Force
CRITICAL
Risk Score: 90
SPRAY-001
Password Spraying
HIGH
Risk Score: 85
AUTH-002
After-Hours Login
MEDIUM
Risk Score: 60
PS-001
Suspicious PowerShell
HIGH
Risk Score: 80
PRIV-001
Privilege Escalation
CRITICAL
Risk Score: 95
MAL-001
Suspicious Process
HIGH
Risk Score: 85

Expected administrative activity:

BRUTE-001
Expected/Admin Activity
LOW
Risk Score: 0
🔎 Example SOC Investigation

A detected incident might look like:

Alert:
Privilege Escalation

User:
john

Source IP:
192.168.1.20

Risk Score:
95

Severity:
CRITICAL

Reason:
User added to local Administrators group

An analyst can move the incident through:

NEW
 ↓
INVESTIGATING
 ↓
RESOLVED

This demonstrates a basic SOC alert-triage workflow.

🧪 Testing

The project uses simulated security events to test detection rules.

Test scenarios include:

Repeated authentication failures
Multiple accounts targeted by one source
Login outside normal hours
Suspicious PowerShell commands
Unauthorized privilege changes
Suspicious executable execution
Legitimate administrator maintenance activity

The simulated dataset allows the detection engine to be tested repeatedly without requiring a live enterprise environment.

🔐 Security Considerations

This project is intended for:

Cybersecurity learning
Detection engineering practice
SOC analyst portfolio development
SIEM concepts
Security monitoring demonstrations

The log data is simulated and does not represent real production security telemetry.

No real credentials, production systems, or sensitive organizational data are required.

🚧 Current Limitations

This is an educational SIEM prototype rather than a production SIEM.

Current limitations include:

CSV-based log storage
Simulated security events
Basic rule-based detection
No real-time log ingestion
No centralized log collector
No authentication system
No production database
Incident status is currently session-based
Limited correlation between different event sources
🔮 Future Improvements

Planned improvements include:

 SQLite incident database
 Persistent incident status
 Analyst notes
 Incident assignment
 Real-time log ingestion
 Syslog support
 Windows Event Log ingestion
 Authentication anomaly detection
 IP reputation checks
 Threat intelligence integration
 More MITRE ATT&CK techniques
 Automated alert correlation
 Email/Slack notifications
 Authentication for SOC users
 Role-Based Access Control
 Elasticsearch integration
 Splunk integration
 Docker deployment
🎓 Learning Objectives

This project demonstrates practical understanding of:

SIEM architecture
SOC monitoring
Security event analysis
Detection rules
Authentication attack detection
Endpoint security monitoring
Alert severity classification
Risk scoring
False-positive reduction
Alert triage
Incident management
MITRE ATT&CK
Python security automation
Git/GitHub
📌 Portfolio Summary
Project

SIEM Alert Noise Reduction & Detection Platform

Objective

Build a lightweight SIEM-style security monitoring platform capable of detecting common attack patterns while reducing unnecessary alerts.

Key Contributions
Developed Python-based security detection rules
Implemented six attack scenarios
Added risk-based alert classification
Implemented trusted-source and administrator filtering
Built a Streamlit SOC dashboard
Added alert filtering and investigation views
Implemented basic incident workflow
Added MITRE ATT&CK mapping
Created a simulated security-event generator
Managed the project using Git and GitHub

👨‍💻 Author
Abhishek Nishad
Bachelor's Degree in Information Technology
Interested in:
Cybersecurity
SOC Operations
Security Analysis
Cloud Security
Detection Engineering
SIEM
Incident Response

⭐ Project Highlights
6 Attack Detection Scenarios
        +
Risk Scoring
        +
False-Positive Filtering
        +
SOC Dashboard
        +
MITRE ATT&CK Mapping
        +
Incident Management
        =
SIEM Alert Noise Reduction Platform
⭐ If you found this project useful

Feel free to explore the repository, review the detection rules, and experiment with the simulated security logs.