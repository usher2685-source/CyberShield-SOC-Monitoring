🛡️ CyberShield – SOC Security Monitoring System

A Python Flask-based educational cybersecurity project for URL risk analysis, reputation checking, and SOC dashboard monitoring.

🚀 Project Overview

CyberShield is a defensive security monitoring application that analyzes website URLs, identifies suspicious indicators, and displays security scan results through a SOC dashboard.

✨ Features

- URL Security Scanner
- Risk Score Analysis
- VirusTotal API Integration
- SOC Dashboard
- Total Scan Statistics
- Scan History Management
- PDF Security Report Generation

🛠️ Technologies Used

- Python
- Flask
- SQLite
- VirusTotal API
- HTML, CSS, JavaScript
- Chart.js
- ReportLab

📸 Screenshots

SOC Dashboard

"Dashboard" (screenshots/dashboard.png)

URL Scanner

"Scanner" (screenshots/scanner.png)

PDF Security Report

"PDF Report" (screenshots/report.png)

📂 Project Structure

CyberShield/
├── main.py
├── README.md
├── requirements.txt
└── screenshots/
    ├── dashboard.png
    ├── scanner.png
    └── report.png

⚙️ Installation

Install the required packages:

pip install -r requirements.txt

Configure your VirusTotal API key securely using an environment variable named "VT_API_KEY".

Run the application:

python main.py

Open the local dashboard:

http://127.0.0.1:5000

📊 Project Modules

1. URL Scanner – Analyzes URL security indicators.
2. VirusTotal Integration – Retrieves available URL reputation information.
3. SOC Dashboard – Displays scan statistics and history.
4. Database – Stores scan records using SQLite.
5. PDF Generator – Creates downloadable security reports.

🎯 Project Objective

To demonstrate practical knowledge of Python programming, web development, API integration, database management, and defensive cybersecurity monitoring.

🔐 Security Disclaimer

This project is developed for educational and defensive security monitoring purposes.

Risk scores are heuristic indicators and do not guarantee that a website is malicious or safe. Do not publish API keys, passwords, or private scan data.

👨‍💻 Author

CyberShield – Cybersecurity Portfolio Project

Category: Cybersecurity / SOC Monitoring
Platform: Python Flask
Project Type: Educational Portfolio Project
