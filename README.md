🛡️ CyberSentinel – Cybercrime Log Anomaly Detector

Detect unusual activity. Protect digital identities.

CyberSentinel is a cybersecurity monitoring platform designed to identify suspicious login activities by analyzing authentication logs. It helps detect unusual access patterns, repeated failed login attempts, unfamiliar devices, and unexpected location changes through a risk-based anomaly detection system.

The project aims to make security log analysis easier to understand through a simple, interactive dashboard that highlights potentially suspicious activities and explains why an event was flagged.

🚨 Problem Statement

With the increasing use of digital platforms, unauthorized account access and suspicious login attempts have become major security concerns.

Traditional log monitoring can make it difficult to identify unusual activities quickly, especially when large numbers of authentication events are generated.

CyberSentinel addresses this challenge by analyzing login logs, assigning risk scores, and highlighting potentially abnormal access patterns.

💡 Our Solution

CyberSentinel processes login activity and evaluates multiple security indicators to identify suspicious behaviour.

Instead of simply marking an event as suspicious, the system provides a risk score, severity level, and reasons behind each detection. This makes the results easier for users to understand and investigate.

✨ Key Features

- Login Anomaly Detection: Identifies potentially suspicious login patterns.
- Risk Scoring: Assigns risk scores to login events based on multiple indicators.
- Unusual Location Detection: Flags unfamiliar locations and rapid location changes.
- Failed Login Monitoring: Detects repeated unsuccessful login attempts.
- Device Monitoring: Identifies logins from unfamiliar devices.
- CSV Log Upload: Allows users to upload their own authentication log datasets.
- Interactive Dashboard: Displays login statistics, suspicious events, and severity levels.
- Model Evaluation: Shows precision, recall, accuracy, false-positive rate, and a confusion matrix.
- Demo Log Generation: Generates synthetic login events for testing and demonstration.

🛠️ Technology Stack

Technology| Purpose
Python| Core application logic
FastAPI| Backend API development
SQLite| Login event storage
HTML| Dashboard structure
CSS| User interface and styling
JavaScript| Frontend interactions and API communication

⚙️ How It Works

1. Log Collection: The system receives login events through generated demo data or CSV uploads.
2. Data Processing: Login records are processed and examined.
3. Anomaly Analysis: The detector evaluates failed attempts, login locations, devices, and login times.
4. Risk Calculation: Each event receives a risk score based on the detected indicators.
5. Severity Classification: Events are categorized according to their risk level.
6. Dashboard Visualization: Users can review suspicious events and understand the reasons behind each detection.
7. Evaluation: Detection results are compared with known labels in the synthetic dataset.

🧠 Detection Approach

The current version uses a rule-based anomaly detection approach.

It evaluates indicators such as:

- Repeated failed login attempts.
- Login activity from unfamiliar locations.
- Rapid changes in login locations.
- Access from unfamiliar devices.
- Login activity during unusual hours.

These indicators contribute to a combined risk score. Events crossing the configured risk threshold are flagged for further investigation.

📊 Evaluation Metrics

CyberSentinel includes the following evaluation metrics:

- Accuracy: Overall proportion of correctly classified events.
- Precision: Proportion of flagged events that are actually labelled suspicious.
- Recall: Proportion of suspicious events successfully detected.
- False Positive Rate: Proportion of normal events incorrectly flagged.
- Confusion Matrix: Summary of true positives, false positives, true negatives, and false negatives.

Evaluation results depend on the dataset and detection rules used.

🚀 Getting Started

1. Clone the repository

git clone https://github.com/RihanShaik18/CyberSentinel.git
cd CyberSentinel

2. Create a virtual environment

python -m venv venv

3. Activate the environment (Windows)

venv\Scripts\activate

4. Install dependencies

pip install -r requirements.txt

5. Run the application

python -m uvicorn main:app --reload

6. Open the application

Visit:

http://127.0.0.1:8000

API documentation:

http://127.0.0.1:8000/docs

📁 Project Structure

CyberSentinel/
│
├── main.py
├── database.py
├── detector.py
├── generator.py
├── requirements.txt
├── README.md
│
└── static/
    ├── index.html
    ├── style.css
    └── app.js

🔮 Future Scope

CyberSentinel can be extended with several advanced cybersecurity capabilities:

- Machine learning-based anomaly detection.
- IP reputation and threat intelligence integration.
- Geographic distance-based impossible-travel detection.
- Real-time log monitoring and alerts.
- User behaviour analytics.
- Advanced security reports and downloadable investigation summaries.
- Role-based access and authentication.
- Integration with SIEM platforms.

🎯 Real-World Applications

CyberSentinel can serve as a foundation for security monitoring in:

- Educational institutions.
- Small and medium-sized businesses.
- Web applications and online platforms.
- Enterprise authentication systems.
- Cybersecurity training and research environments.

⚠️ Disclaimer

This project is developed for educational, demonstration, and hackathon purposes. The current implementation uses synthetic login data and rule-based detection. It is not a replacement for a production-grade Security Information and Event Management (SIEM) platform.

👨‍💻 Project Information

Project Name: CyberSentinel
Problem Statement: Cybercrime Log Anomaly Detector (FOR04)
Event: HACKDAY 2.0
Development: Individual Hackathon Project
Developer: Rehan Shaik

---

CyberSentinel – Detect unusual activity. Protect digital identities. 🛡️
