# Secure Password Manager — Security Implementation

**Project:** Implementing Security into a Secure Password Manager Application  
**Author:** Atharva Devendra Kshirsagar  
**Organization:** First Quadrant Labs — Research Project  

## Overview

This project configures and demonstrates a secure password management solution using only **free and open-source software**, following [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) best practices.

**Stack used:**
- **KeePassXC** — Cross-platform desktop vault (AES-256 + Argon2)
- **Vaultwarden** — Self-hosted Bitwarden-compatible server (Docker) for MFA, RBAC, sharing, audit
- **OpenSSL** — Independent encryption verification
- **FreeOTP / Authy** — MFA authenticator apps
- **Elastic Stack (ELK)** — Centralized logging (optional)

## Repository Structure

```
password-manager-security/
├── README.md                          # This file
├── scripts/
│   ├── crypto_demo.py                 # AES-256 + Argon2/PBKDF2 + HMAC proof-of-concept
│   └── password_health.py             # Weak/reused/breached password detection
├── docs/
│   ├── D1_Security_Architecture.docx  # Architecture diagram + control mapping
│   ├── D2_Encryption_Key_Management.docx
│   ├── D3_Authentication_RBAC.docx
│   ├── D4_Backup_Recovery.docx
│   ├── D5_CrossPlatform_Deployment.docx
│   ├── D6_Usability_Features.docx
│   ├── D7_Monitoring_Logging.docx
│   └── D8_User_Training.docx
├── screenshots/                       # Evidence of practical implementation
│   └── (screenshots added as work progresses)
└── architecture/
    └── architecture.png               # Security architecture diagram
```

## Deliverables

| # | Deliverable | Document |
|---|-------------|----------|
| 1 | Security Architecture Document | `docs/D1_Security_Architecture.docx` |
| 2 | Encryption & Key Management Plan | `docs/D2_Encryption_Key_Management.docx` |
| 3 | Authentication & RBAC Configuration Guide | `docs/D3_Authentication_RBAC.docx` |
| 4 | Backup & Recovery Documentation | `docs/D4_Backup_Recovery.docx` |
| 5 | Cross-Platform Deployment Guide | `docs/D5_CrossPlatform_Deployment.docx` |
| 6 | Usability Feature Configuration | `docs/D6_Usability_Features.docx` |
| 7 | Monitoring & Logging Setup | `docs/D7_Monitoring_Logging.docx` |
| 8 | User Training Materials | `docs/D8_User_Training.docx` |

## Running the Proof-of-Concept Scripts

### Prerequisites
```bash
sudo apt install -y keepassxc openssl python3-pip
pip3 install argon2-cffi cryptography requests --break-system-packages
```

### Cryptographic Demo (Deliverable 2 evidence)
Demonstrates AES-256-GCM encryption, both PBKDF2 and Argon2id key derivation, HMAC-SHA256 integrity check, and a tamper detection test.
```bash
python3 scripts/crypto_demo.py
```

### Password Health Check (Deliverable 6 evidence)
Scans sample credentials for weak, reused, and breached passwords using Have I Been Pwned k-anonymity API.
```bash
python3 scripts/password_health.py
```

## Vaultwarden Deployment (Deliverables 3, 6, 7)
```bash
docker run -d --name vaultwarden \
  -e WEBSOCKET_ENABLED=true \
  -v /home/$USER/vw-data/:/data/ \
  -p 8080:80 \
  vaultwarden/server:latest
```
Then open `http://localhost:8080` to create an account, enable MFA, configure RBAC, and view audit logs.

## Tools Used (all free & open-source)

| Tool | Purpose |
|------|---------|
| KeePassXC | Desktop vault, browser extension, backup |
| Vaultwarden | MFA, RBAC, sharing, audit logging |
| OpenSSL | Independent encryption verification |
| FreeOTP / Authy | TOTP authenticator for MFA |
| Docker | Container runtime for Vaultwarden |
| Python 3 | Crypto PoC and health check scripts |

## License

This project is for educational/research purposes as part of the First Quadrant Labs research program.
