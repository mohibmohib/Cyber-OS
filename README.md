# 🛡️ CyberOS — Modular Cybersecurity Testing Framework

```
  ██████╗██╗   ██╗██████╗ ███████╗██████╗      ██████╗ ███████╗
 ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗    ██╔═══██╗██╔════╝
 ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝    ██║   ██║███████╗
 ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗    ██║   ██║╚════██║
 ╚██████╗   ██║   ██████╔╝███████╗██║  ██║    ╚██████╔╝███████║
  ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝     ╚═════╝ ╚══════╝
```
                     CYBER ORCHESTRATION STUDIO  
                               v1.0.0
             "Offensive by design. Defensive by purpose." 
> ⚠️ **For authorized lab/CTF environments ONLY. Never use against systems you don't own or have written permission to test. The author is not responsible for any misuse.**

A modular, AI-powered cybersecurity testing framework built for learning authentication security in controlled environments. Combines a Hydra-style CLI, multi-protocol auth testing (HTTP, HTTPS, FTP, SSH), smart wordlist generation, web form analysis, and an AI assistant powered by Groq.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🖥️ Hydra-style CLI | Full argparse-based command-line interface |
| 🔐 HTTP Module | HTML forms, JSON API, Basic/Digest/NTLM, multi-step, Selenium fallback |
| 🔒 HTTPS Module | Everything HTTP does + TLS inspection, cert expiry, weak cipher detection, mTLS |
| 📁 FTP Module | Standard FTP + Explicit FTPS (FTP over TLS), custom ports |
| 💻 SSH Module | Password, keyboard-interactive, private key, legacy cipher support, IPv6 |
| ⚡ Parallel Engine | Async execution with `asyncio + aiohttp`, up to 50 threads |
| 📝 Wordlist Generator | Smart password list from name, year, keywords + leet-speak mutations |
| 🌐 Web Analyzer | Login form structure analyzer — no credentials sent |
| 🤖 AI Assistant | Groq-powered chatbot for commands, log analysis, security education |
| 📊 Logging & Reports | Full session logs + structured JSON reports |

---

## 📋 Requirements

- Python **3.10** or higher
- Kali Linux / Ubuntu / any Linux distro (Windows also works)
- A free [Groq API key](https://console.groq.com/keys)

---

## 🚀 Installation

### Step 1 — Clone the repository
```bash
git clone https://github.com/mohibmohib/cyber-framework.git
cd cyber-framework
```

### Step 2 — Create a virtual environment
```bash
python -m venv venv
source venv/bin/activate
```
> On Windows: `venv\Scripts\activate`

### Step 3 — Install dependencies
```bash
pip install -r requirement.txt
```

### Step 4 — Set up your API key
```bash
cp .env.example .env
nano .env
```
Add your Groq API key:
```
GROQ_API_KEY=your_groq_key_here
```
Get your free key at: **https://console.groq.com/keys**

### Step 5 — Verify setup
```bash
python ai/assistant.py
```
Expected output:
```
✓ groq package found
✓ GROQ_API_KEY is set (gsk_...xxxx)
✓ API reply: I am the CyberOS assistant...
```

---

## 🖥️ CLI Reference

### Basic Syntax
```bash
python main.py -m <module> --target <URL/IP> -u <username> -w <wordlist> [options]
```

### All Flags

| Flag | Description | Default |
|------|-------------|---------|
| `-m, --module` | Module: `http` `https` `ftp` `ssh` | required |
| `--target, -tgt` | Target URL or IP address | required |
| `-u, --username` | Single username | required* |
| `-U, --userlist` | Path to username list file | — |
| `-w, --wordlist` | Path to wordlist file | required* |
| `--generate-wordlist` | Auto-generate wordlist instead of a file | — |
| `--name` | Name for wordlist generation | — |
| `--year` | Birth year for wordlist generation | — |
| `--keywords` | Extra keywords for wordlist | — |
| `-t, --threads` | Concurrent threads (max 50) | `5` |
| `--timeout` | Connection timeout in seconds | `10` |
| `--delay` | Delay between attempts (seconds) | `0` |
| `--port, -p` | Custom target port | auto |
| `--stop-on-success` | Stop all threads on first success | `True` |
| `--analyze` | Analyze a login form (no attack) | — |
| `--chat` | Start interactive AI assistant | — |
| `--analyze-logs` | Feed log file to AI for analysis | — |
| `--generate-only` | Generate wordlist only, no testing | — |
| `-o, --output` | Save JSON report to custom path | auto |
| `--no-log` | Disable file logging | — |
| `-q, --quiet` | Suppress banner output | — |

---

## 📖 Usage Examples

### 🔵 HTTP Module

Tests standard HTTP login forms, JSON APIs, Basic/Digest/NTLM auth:

```bash
# Basic form login
python main.py -m http --target http://localhost/login -u admin -w wordlist/wordlist.txt

# With 10 threads and 1 second delay
python main.py -m http --target http://192.168.1.10/login -u admin -w wordlist.txt -t 10 --delay 1

# Test multiple usernames from a file
python main.py -m http --target http://localhost/login -U userlist.txt -w wordlist.txt

# Auto-generate wordlist and test
python main.py -m http --target http://localhost/login -u admin --generate-wordlist --name ali --year 2002

# With keywords
python main.py -m http --target http://localhost/login -u admin --generate-wordlist --name ali --year 2002 --keywords cricket lahore
```

**Supported HTTP auth types (auto-detected):**
- HTML form login (DVWA, WordPress, Django, Laravel, phpMyAdmin)
- JSON / REST API login
- HTTP Basic Auth
- HTTP Digest Auth
- NTLM Auth (Windows/IIS) — requires `pip install requests-ntlm`
- Multi-step login (username page → password page)
- Selenium fallback for JS-rendered logins (React, Vue, Angular) — requires `pip install selenium`

---

### 🔒 HTTPS Module

All HTTP features PLUS full TLS/SSL inspection and certificate analysis:

```bash
# Standard HTTPS login
python main.py -m https --target https://192.168.1.10/login -u admin -w wordlist.txt

# Self-signed certificate lab server (SSL verify disabled by default for lab use)
python main.py -m https --target https://192.168.1.10/login -u admin -w wordlist.txt

# http:// gets auto-upgraded to https:// automatically
python main.py -m https --target http://192.168.1.10/login -u admin -w wordlist.txt

# Custom HTTPS port
python main.py -m https --target https://192.168.1.10/login -u admin -w wordlist.txt --port 8443

# Bare IP without scheme (https:// added automatically)
python main.py -m https --target 192.168.1.10/login -u admin -w wordlist.txt
```

**HTTPS-specific capabilities (on top of HTTP):**

| Capability | Details |
|-----------|---------|
| ✅ Self-signed certs | Works on lab VMs and internal servers out of the box |
| ✅ Valid CA certs | Works on real HTTPS websites |
| ✅ TLS version detection | TLSv1.2, TLSv1.3, etc. |
| ✅ Cipher suite inspection | Shows exact cipher being used |
| ✅ Certificate expiry check | Warns if cert expires within 30 days |
| ✅ Expired cert detection | Flags expired certificates |
| ✅ Self-signed detection | Auto-warns user |
| ✅ Weak TLS detection | Flags TLS 1.0 / TLS 1.1 / SSLv3 |
| ✅ Weak cipher detection | Flags RC4, DES, 3DES, MD5, NULL, EXPORT |
| ✅ HSTS detection | Checks Strict-Transport-Security header |
| ✅ mTLS / client cert auth | Pass `--client-cert` for enterprise environments |
| ✅ JSON API login | REST APIs over HTTPS |
| ✅ HTTP Basic / Digest Auth | Over HTTPS |
| ✅ CSRF token handling | All major frameworks |
| ✅ CAPTCHA detection | Warns and skips attempt automatically |
| ✅ Rate limit detection | Auto-warns on 429 responses |
| ✅ SNI support | Virtual hosting with multiple certs |

**TLS info shown in output:**
```
  TLS Info:
    tls_version     : TLSv1.3
    cipher          : TLS_AES_256_GCM_SHA384
    subject         : *.example.com
    issuer          : Let's Encrypt Authority X3
    valid_until     : Dec 31 2025
    self_signed     : False
    expired         : False
    expiring_soon   : False
    weak_tls        : False
    weak_cipher     : False
```

---

### 📁 FTP Module

```bash
# Standard FTP (port 21)
python main.py -m ftp --target 192.168.1.10 -u admin -w wordlist.txt

# Custom FTP port
python main.py -m ftp --target 192.168.1.10 -u admin -w wordlist.txt --port 2121

# FTP URL format
python main.py -m ftp --target ftp://192.168.1.10 -u admin -w wordlist.txt

# With threads
python main.py -m ftp --target 192.168.1.10 -u admin -w wordlist.txt -t 5
```

**Supported formats:**
- `192.168.1.10` → port 21
- `192.168.1.10:2121` → custom port
- `ftp://192.168.1.10` → strips scheme
- `ftps://192.168.1.10` → explicit FTPS

---

### 💻 SSH Module

```bash
# Basic SSH (port 22)
python main.py -m ssh --target 192.168.1.10 -u root -w wordlist.txt

# Custom port
python main.py -m ssh --target 192.168.1.10 -u msfadmin -w wordlist.txt --port 2222

# With 10 threads
python main.py -m ssh --target 192.168.1.10 -u root -w wordlist.txt -t 10

# IPv6 target
python main.py -m ssh --target "[::1]" -u root -w wordlist.txt
```

**SSH auth flow (automatic):**
1. Key auth — if `--key-path` provided
2. Password auth — standard method
3. Keyboard-interactive fallback — for older OpenSSH, Cisco, routers
4. Legacy cipher retry — auto-retried for old/embedded devices

**Supported SSH formats:**
- `192.168.1.10` → port 22
- `192.168.1.10:2222` → custom port
- `ssh://10.0.0.1:2222` → URL format
- `root@192.168.1.10` → strips username prefix
- `[::1]:22` → IPv6 bracket notation
- `2001:db8::1` → bare IPv6

---

### 🌐 Web Form Analyzer

Analyzes login page structure — **no credentials ever sent, completely passive:**

```bash
python main.py --analyze http://localhost/login
python main.py --analyze https://target.com/login
python main.py --analyze http://192.168.1.10/dvwa/login.php
```

**What it detects:**
- Form method (POST/GET), action URL, all input fields
- CSRF tokens — supports DVWA, Django, Laravel, Rails, ASP.NET, WordPress, Flask, Express, Angular, Tornado, Symfony, phpBB and more
- CAPTCHA — reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile, image CAPTCHA
- Security headers — HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- Cookie security flags — HttpOnly, Secure, SameSite
- Technology fingerprinting — PHP, Apache, Nginx, Django, Laravel, WordPress, etc.
- Rate limiting headers
- Full redirect chain
- Frame/iframe detection (phpMyAdmin style)
- JS-rendered login detection (React, Vue, Angular, Next.js, Svelte)
- HTTP Basic / Digest / NTLM auth detection

**Example output:**
```
  Login Form Detected
  ─────────────────────────────────────────────
  Form 1
    Method              POST
    Action              http://localhost/login.php
    CSRF token          user_token  ✓
    CAPTCHA             not detected  ✓

    Input fields:
      • [text]     username  (required)
      • [password] password  (required) — autocomplete: off
      • [submit]   Login

    Hidden fields:
      • user_token = abc123...  ← CSRF token

  Technology stack:
    • PHP
    • Apache

  Security notes:
    ✓ CSRF token: user_token
    ⚠ No CAPTCHA on password field — brute force possible
    ⚠ Missing security header: Strict-Transport-Security (HSTS)
    ⚠ Missing security header: Content-Security-Policy (CSP)
```

---

### 📝 Wordlist Generator

```bash
# Generate and save only (no attack)
python main.py --generate-only --name mohib --year 2002

# With extra keywords
python main.py --generate-only --name mohib --year 2002 --keywords cricket pakistan lahore

# Save to custom path
python main.py --generate-only --name mohib --year 2002 -o wordlist/custom.txt

# Generate and use immediately in attack
python main.py -m http --target http://localhost/login -u admin --generate-wordlist --name mohib --year 2002
```

**Generation strategies:**

| Strategy | Example (name=ali, year=2002) |
|----------|-------------------------------|
| Basic variants | `ali`, `Ali`, `ALI` |
| Year combos | `ali2002`, `ali_2002`, `2002ali`, `ali02` |
| Common suffixes | `ali123`, `ali@123`, `ali!`, `ali786` |
| Leet-speak | `4li`, `@li`, `4l1`, `@l1` |
| Date variants | `01012002`, `2002-01-15`, `02!` |
| Keyword combos | `alicricket`, `lahorecricket2002` |
| Universal patterns | `password123`, `admin@123`, `pakistan`, `pak123` |

Up to **5000** unique passwords generated per run.

---

### 🤖 AI Assistant

```bash
python main.py --chat
```

**Commands inside chat:**

| Command | Example | What it does |
|---------|---------|-------------|
| Normal message | `how do I test SSH?` | General Q&A |
| `!cmd <desc>` | `!cmd test ftp on 192.168.1.10 as admin` | Generates CLI command |
| `!explain <topic>` | `!explain rate limiting` | Explains security concept |
| `!logs <file>` | `!logs logs/session.log` | AI analyzes your log file |
| `!wordlist <context>` | `!wordlist Pakistani user born 2002` | Password pattern advice |
| `exit` | `exit` | Quit the assistant |

**AI roles (auto-detected from your message):**
- **Command Generator** — turns plain English into CLI commands
- **Log Analyzer** — finds patterns, weak passwords, explains results
- **Security Educator** — explains CSRF, CAPTCHA, rate limiting, OWASP Top 10, bcrypt, MFA, session management
- **Wordlist Advisor** — suggests mutations, leet-speak, cultural patterns

```bash
# Analyze logs directly without entering chat
python main.py --analyze-logs logs/session_20240101.log
```

---

## 📁 Project Structure

```
cyber-framework/
├── main.py                  # CLI entry point — all flags and routing
├── config.py                # Configuration (loads from .env)
├── requirement.txt          # Python dependencies
├── .env.example             # API key template — copy to .env
├── .gitignore               # Protects .env, keys, logs, venv
│
├── ai/
│   ├── assistant.py         # Groq AI (4 roles: command/log/educator/wordlist)
│   └── __init__.py
│
├── core/
│   ├── orchestrator.py      # Async multi-thread execution engine
│   ├── logger.py            # Logging + colored terminal output
│   └── __init__.py
│
├── modules/
│   ├── http.py              # HTTP — forms, JSON, Basic, Digest, NTLM, Selenium
│   ├── https.py             # HTTPS — all HTTP + TLS inspection + cert analysis
│   ├── ftp.py               # FTP / explicit FTPS
│   ├── ssh.py               # SSH — password, key, keyboard-interactive, legacy
│   └── __init__.py
│
├── web/
│   ├── analyzer.py          # Login form analyzer (read-only, no credentials sent)
│   └── __init__.py
│
├── wordlist/
│   ├── generator.py         # Smart wordlist generator with leet-speak engine
│   └── __init__.py
│
├── logs/                    # Session logs — auto-created (git ignored)
└── reports/                 # JSON reports — auto-created (git ignored)
```

---

## ⚙️ Configuration

All settings in `config.py`, loaded from your `.env` file:

| Setting | Default | Description |
|---------|---------|-------------|
| `GROQ_API_KEY` | — | Your Groq API key (required) |
| `GROQ_MODEL` | `llama-3.1-8b-instant` | AI model used |
| `DEFAULT_THREADS` | `5` | Default concurrent threads |
| `DEFAULT_TIMEOUT` | `10` | Default request timeout (seconds) |
| `DEFAULT_DELAY` | `0.0` | Default delay between attempts |
| `MAX_THREADS` | `50` | Maximum allowed threads |
| `LOG_DIR` | `logs` | Directory for session logs |
| `REPORT_DIR` | `reports` | Directory for JSON reports |

---

## 📦 Dependencies

```
groq                 # Groq AI API client
python-dotenv        # Loads .env file
requests             # HTTP/HTTPS requests
paramiko             # SSH module
aiohttp              # Async HTTP engine
beautifulsoup4       # HTML form parsing
urllib3              # HTTP utilities
dotenv
```

Optional extras:
```bash
pip install selenium          # JS-rendered login support (React/Vue/Angular)
pip install requests-ntlm     # NTLM auth support (Windows/IIS)
pip install pyftpdlib          # Spin up local FTP server for testing
```

---

## 🔒 Security & Ethics

- ✅ Only test systems you **own** or have **written permission** to test
- ✅ Use in **isolated lab environments** (VMs, local servers, CTF platforms)
- ✅ Recommended labs: [DVWA](https://github.com/digininja/DVWA), [Metasploitable2](https://sourceforge.net/projects/metasploitable/), [HackTheBox](https://www.hackthebox.com), [TryHackMe](https://tryhackme.com)
- ❌ Never use on production systems or real websites without authorization
- ❌ The author is **not responsible** for any misuse of this tool

---

## 🐛 Troubleshooting

**`groq package not installed`:**
```bash
pip install groq
```

**`GROQ_API_KEY not set`:**
```bash
cat .env    # check file exists and has key
```

**`ModuleNotFoundError`:**
```bash
pip install -r requirement.txt
```

**SSL errors on HTTPS module:**
```bash
# Self-signed certs are handled automatically (verify_ssl=False by default in lab mode)
# If still failing, check HTTPS is running:
curl -k https://192.168.1.10/login
```

**SSH: `No matching key exchange method`:**
```bash
# SSH module auto-retries with legacy ciphers — this is handled automatically
# If still failing, check manually:
ssh -o KexAlgorithms=+diffie-hellman-group1-sha1 user@192.168.1.10
```

**FTP: `Connection refused`:**
```bash
nmap -p 21 192.168.1.10    # verify FTP is running
```

**Virtual environment not activating:**
```bash
source venv/bin/activate     # Linux/Mac
venv\Scripts\activate        # Windows CMD
```

---

## 🔄 Clone & Run on a New Device

```bash
git clone https://github.com/mohibmohib/cyber-framework.git
cd cyber-framework
python -m venv venv
source venv/bin/activate
pip install -r requirement.txt
cp .env.example .env
nano .env          # paste your GROQ_API_KEY
python main.py --chat
```

---

## 👤 Author

**Mohib** — [@mohibmohib](https://github.com/mohibmohib)

> Built on Kali Linux 🐉 | Powered by Groq AI ⚡ | For educational use only 📚
