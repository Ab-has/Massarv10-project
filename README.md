# Goal 3 Vulnerable Flask Web App

## Purpose

This project is the intentionally vulnerable baseline web application for Goal 3 of a red-team / blue-team VMware lab. VM1 hosts the target app, VM3 attacks it, and VM2 can collect or inspect logs in later goals.

This application is intentionally insecure. Keep it on the controlled host-only lab network only. Do not expose it to the internet.

## Lab Network Plan

| VM | Role | IP Address |
|---|---|---|
| VM1 | Target / Vulnerable Web App | `192.168.88.130` |
| VM2 | SIEM / Log Collection | `192.168.88.131` |
| VM3 | Attacker | `192.168.88.132` |

Expected app URL from VM3:

```text
http://192.168.88.130:5000
```

## Features

- `/` landing page with links and feature status.
- `/upload` intentionally weak file upload that saves files into `uploads/`.
- `/uploads/<filename>` public route for uploaded files.
- `/xss` reflected XSS demo that intentionally renders input without escaping.
- `/command` OS command injection demo that runs `ping -c 2 <user input>` with `shell=True`.
- `/sqli` optional SQLite SQL injection login demo with unsafe string formatting.
- `vulnapp.log` records page visits, uploads, XSS submissions, command requests, and SQL login attempts.

## Folder Structure

```text
redblue-vulnapp/
├── app.py
├── requirements.txt
├── README.md
├── run.sh
├── data/
│   └── vulnapp.db
├── uploads/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── upload.html
│   ├── upload_result.html
│   ├── xss.html
│   ├── command.html
│   ├── command_result.html
│   ├── sqli_login.html
│   └── sqli_result.html
└── static/
    └── style.css
```

The SQLite database is created automatically when the app starts.

## VM1 Setup

Create the folder on VM1:

```bash
mkdir -p ~/redblue-vulnapp
cd ~/redblue-vulnapp
```

Install Python requirements on VM1:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

If VM1 has no internet because it is host-only, temporarily add a NAT adapter, install packages, then remove or disable the NAT adapter again.

Copy these project files into `~/redblue-vulnapp`, then run:

```bash
chmod +x run.sh
./run.sh
```

The app listens on all interfaces:

```text
0.0.0.0:5000
```

Confirm the listening port:

```bash
ss -tulpn | grep :5000
```

Expected:

```text
LISTEN ... 0.0.0.0:5000
```

## VM3 Test URLs

Open these from VM3:

```text
http://192.168.88.130:5000/
http://192.168.88.130:5000/upload
http://192.168.88.130:5000/xss
http://192.168.88.130:5000/command
http://192.168.88.130:5000/sqli
```

Curl test from VM3:

```bash
curl -I http://192.168.88.130:5000
```

Expected:

```text
HTTP/1.1 200 OK
```

Ping test from VM3:

```bash
ping -c 3 192.168.88.130
```

Expected:

```text
0% packet loss
```

## Demo Credentials

| Username | Password | Role |
|---|---|---|
| `admin` | `admin123` | `admin` |
| `student` | `student123` | `user` |

## Screenshot Evidence Checklist

1. VM1 IP address using `ip a`.
2. Flask app running on VM1 using `./run.sh`.
3. Port 5000 listening using `ss -tulpn | grep :5000`.
4. VM3 reaching the app landing page.
5. File Upload page.
6. File uploaded successfully.
7. Uploaded file accessible from browser.
8. XSS page reflecting input.
9. Command Injection page showing command output.
10. SQL Injection login page and result.
11. Application log file using `tail -n 30 vulnapp.log`.

## Known Limitations

- Flask development server is acceptable for this controlled lab demo only.
- Uploaded PHP files are web-accessible but will not execute unless Apache/PHP is separately configured.
- The application is intentionally insecure and must remain on the host-only network.
- Do not expose this app to the internet.
