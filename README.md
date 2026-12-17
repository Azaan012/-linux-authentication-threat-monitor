# Linux Authentication Threat Monitor

A Python-based cybersecurity project that analyzes Linux authentication logs and identifies suspicious login activity through IP-based monitoring and risk classification.

## Features

- Linux authentication log analysis
- Failed and successful login detection
- IP-based attempt counting
- LOW, MEDIUM and HIGH risk classification
- Authentication event correlation
- Security dashboard using Streamlit
- Login activity charts and analytics
- CSV report generation
- Incident management system

## Technologies

- Python
- Linux / Kali Linux
- Pandas
- Streamlit
- CSV and JSON

## Project Structure

```text
login-monitor/
├── auth.log
├── monitor.py
├── dashboard.py
├── security_report.txt
├── security_report.csv
├── incidents.json
└── README.md
```

## Run the Project

Install dependencies:

```bash
pip install streamlit pandas
```

Run the analyzer:

```bash
python3 monitor.py
```

Launch the dashboard:

```bash
streamlit run dashboard.py
```

## Risk Classification

- LOW: 1–2 failed attempts
- MEDIUM: 3–4 failed attempts
- HIGH: 5 or more failed attempts

These are educational thresholds, not definitive indicators of compromise.

## Disclaimer

This project is designed for educational purposes using sample authentication logs. It is not a production-grade security monitoring system.

## Author

M.Azan  
Python | Linux | Cybersecurity | SOC Learning
