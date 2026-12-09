# 🛡️ Honeypot System

A web-based cybersecurity monitoring and attack-logging prototype built with **Python**, **Flask**, **SQLite**, and **HTML/CSS/JavaScript**.

**Authors:** Sagar Bhandari & Gaurav Sharma  
**Program:** B.Tech Cyber Security — Major Project (2026–2027)  
**Institution:** Faculty of Technology, Veer Madho Singh Bhandari Uttarakhand Technical University

---

## Overview

The Honeypot System exposes controlled decoy web endpoints (`/decoy-admin`, `/decoy-login`, `/decoy-api`). When an external client or test tool sends a request to any decoy route, the application captures selected request metadata, sanitizes and classifies the event using rule-based checks, stores it in an SQLite database, and displays it on a login-protected administrator dashboard.

---

## Prerequisites

- Python 3.9 or higher
- `pip` (Python package manager)
- Modern web browser

---

## Setup & Installation

1. **Create and activate a virtual environment:**

   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate
   ```

2. **Install dependencies:**

   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application (automatically initializes `instance/honeypot.db`):**

   ```bash
   python app.py
   ```

---

## Accessing the Application

- **Home Page:** `http://127.0.0.1:5000/`
- **Admin Login:** `http://127.0.0.1:5000/login`
  - Default demo username: `admin`
  - Default demo password: `admin123`
- **Decoy Endpoints (Monitored):**
  - `http://127.0.0.1:5000/decoy-admin`
  - `http://127.0.0.1:5000/decoy-login`
  - `http://127.0.0.1:5000/decoy-api`

---

## Running Tests

Execute the automated test suite (runs against an isolated temporary database):

```bash
python -m unittest tests/test_routes.py -v
```

---

## Safety, Privacy & Shutdown

- **Authorized Lab Use Only:** Run this prototype only on `localhost` or an isolated lab network. Do not expose it directly to the public internet without proper hardening (HTTPS, strong secrets, firewall rules, WSGI server).
- **No Payload Execution:** All incoming headers, paths, and request bodies are treated strictly as untrusted text and are never executed.
- **Shutdown:** Press `Ctrl+C` in the terminal to stop the Flask server. To clear collected test logs, stop the server and delete `instance/honeypot.db`.
