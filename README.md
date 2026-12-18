# Linux Authentication Threat Monitor

A Python-based defensive security project that analyzes Linux authentication logs, identifies suspicious login activity, classifies IP-based risks, and displays security insights through a Streamlit dashboard.

## Project Overview
## Dashboard Preview

![M.AZAN SOC Dashboard](dashboard.png)
The Linux Authentication Threat Monitor is a beginner SOC/Blue Team project designed to demonstrate basic authentication log analysis and security monitoring.

It processes authentication events, detects repeated failed login attempts, and highlights potentially suspicious activity for further investigation.

## Features

- Authentication log analysis
- Failed and successful login tracking
- IP-based failed login counting
- Risk classification (Low, Medium, High)
- Suspicious login correlation
- Security alerts and threat summaries
- Interactive Streamlit dashboard
- Incident management (Open, Investigating, Resolved)
- CSV security report export
- Authentication event timeline

## Technologies Used

- Python
- Streamlit
- Pandas
- Linux / Kali Linux
- Git and GitHub

## Project Structure

```text
login-monitor/
├── dashboard.py
├── monitor.py
├── README.md
├── requirements.txt
└── .gitignore
```

## Installation

Clone the repository:

```bash
git clone git@github.com:Azaan012/-linux-authentication-threat-monitor.git
```

Move into the project directory:

```bash
cd -linux-authentication-threat-monitor
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the authentication log analyzer:

```bash
python monitor.py
```

Launch the dashboard:

```bash
streamlit run dashboard.py
```

Open the local URL displayed in your terminal to access the dashboard.

**Note:** The project uses a local `auth.log` input file. Use synthetic test events or appropriately sanitized logs. Do not upload real sensitive authentication logs.

## Learning Objectives

- Understanding Linux authentication logs
- Identifying repeated failed login attempts
- Basic security event correlation
- Understanding IP-based risk classification
- Building a basic SOC monitoring dashboard
- Generating security reports

## Project Status

Completed beginner-level portfolio project. Further improvements and testing are planned.

## Author

**M.Azan**

Python | Cybersecurity | Blue Team / SOC

GitHub: [@Azaan012](https://github.com/Azaan012)
