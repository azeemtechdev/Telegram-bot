# 🛡️ Security Ops Telegram Bot

A modular, security-focused Telegram bot that puts a reconnaissance, threat-intel,
and monitoring toolkit in your pocket. Built for **authorized** security work —
penetration testing engagements, CTF practice, and defending your own assets.

Control it entirely from Telegram chat:

```
/dns example.com
/tls example.com
/portscan 10.0.0.5
/watch cert example.com
```

---

## ⚖️ Read this first: authorized use only

This bot has two kinds of commands:

- **Passive / OSINT / threat-intel** — these only query **public data** (DNS
  records, WHOIS, Certificate Transparency logs, reputation APIs). They touch
  no private system and need no authorization.
- **Active commands** (`/portscan`, `/watch ports`) — these **connect to the
  target directly**. They will only run against hosts you've listed in
  `scope.yaml`, your *rules-of-engagement* file.

The scope file isn't the bot limiting *you* — it's **your record that you were
authorized**. When a client signs off on testing their assets, you add those
assets to `scope.yaml` and the bot scans them at full power. Anything not listed
is refused. This is exactly how professional pentesters document scope, and it
protects you: it's proof of what you were cleared to test, and it stops one
engagement from bleeding into another.

> **Only test systems you own or have explicit written permission to test.**
> Unauthorized scanning/access is illegal in most jurisdictions regardless of
> intent.

---

## 📋 Command reference

### Passive OSINT (no scope needed)

| Command | Description | Example |
|---|---|---|
| `/dns <domain>` | A / AAAA / MX / NS / TXT records | `/dns example.com` |
| `/whois <domain>` | Registration details (registrar, dates, org) | `/whois example.com` |
| `/headers <url>` | HTTP response headers + security-header audit | `/headers https://example.com` |
| `/subs <domain>` | Subdomain enumeration via Certificate Transparency logs | `/subs example.com` |
| `/tls <host[:port]>` | TLS cert: issuer, SANs, expiry, self-signed, fingerprint | `/tls example.com` |
| `/audit <host>` | Combined posture report (DNS + TLS + headers) with a letter grade | `/audit example.com` |

### Threat intelligence (public APIs; key needed where noted)

| Command | Description | API key |
|---|---|---|
| `/vt <hash\|ip\|domain>` | VirusTotal reputation (auto-detects input type) | `VIRUSTOTAL_API_KEY` |
| `/shodan <ip>` | Shodan host info: org, open ports, known vulns | `SHODAN_API_KEY` |
| `/abuseip <ip>` | AbuseIPDB abuse-confidence score + reports | `ABUSEIPDB_API_KEY` |
| `/cve <CVE-ID>` | NVD CVE details + CVSS score | *none* |

### Breach checks

| Command | Description | API key |
|---|---|---|
| `/pwnedpw <password>` | Is this password in known breaches? | *none* (free) |
| `/pwned <email>` | Breached accounts for an email | `HIBP_API_KEY` |

> **How `/pwnedpw` protects your password:** it hashes the password with SHA-1,
> sends only the **first 5 characters** of that hash to the API, and matches the
> rest **locally**. Your password — and even its full hash — never leave your
> machine. This is called *k-anonymity*. Still, prefer testing *candidate* or
> *suspected* passwords, and delete the chat message afterward.

### Active recon (requires target in `scope.yaml`)

| Command | Description | Example |
|---|---|---|
| `/scope` | Show your authorized targets | `/scope` |
| `/portscan <host> [ports]` | TCP scan with banner grabbing | `/portscan 10.0.0.5 1-1000` |

`ports` accepts a list (`22,80,443`) or a range (`1-1000`). With no ports given,
it scans a curated set of common ports. Each open port shows the detected
service or grabbed banner.

### Monitoring (the bot alerts you proactively)

| Command | Description |
|---|---|
| `/watch cert <host>` | Alert when the TLS cert is expiring (≤30 days) or expired |
| `/watch ports <host>` | Alert when open ports change (**scope-gated**) |
| `/watches` | List your active watches |
| `/unwatch <id>` | Remove a watch |

A background job runs every `MONITOR_INTERVAL_MIN` minutes (default 60), checks
each watch, and messages you only when something **changes**. Watches persist
across restarts (saved in `watches.json`).

### Utility

| Command | Description |
|---|---|
| `/myid` | Show your Telegram user ID (for the allowlist) |
| `/help` | Full command list |
| `/start` | Confirm the bot is online |

---

## 🚀 Setup — step by step

### 1. Prerequisites

- **Python 3.11+** (developed on 3.13)
- A **Telegram account**

### 2. Get the code and install dependencies

```bash
git clone <your-repo-url>
cd Telegram-bot

# (recommended) use a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

### 3. Create your bot with BotFather

1. Open Telegram and message [**@BotFather**](https://t.me/BotFather).
2. Send `/newbot`, pick a name and a username (must end in `bot`).
3. BotFather replies with a **token** like `8012345678:AAE...`. Copy it.

### 4. Configure secrets

```bash
cp .env.example .env
```

Open `.env` and paste your token:

```ini
TELEGRAM_BOT_TOKEN=8012345678:AAE...
ALLOWED_USER_IDS=
```

Leave `ALLOWED_USER_IDS` blank for now — you'll fill it in step 6.

### 5. Define your authorized targets

```bash
cp scope.yaml.example scope.yaml
```

Edit `scope.yaml` to list what you're allowed to actively test:

```yaml
engagements:
  - name: "My home lab"
    authorized_by: "self"
    added: "2026-12-01"
    targets:
      - "10.0.0.0/24"
      - "192.168.56.0/24"
      - "*.mylab.local"
```

Supported target forms: exact hostname (`app.client.com`), wildcard
(`*.client.com`), single IP (`203.0.113.10`), CIDR range (`10.0.0.0/24`).

### 6. First run & lock it down to you

```bash
python bot.py
```

In Telegram, open your bot and send `/myid`. It replies with your numeric ID.
Put that number in `.env`:

```ini
ALLOWED_USER_IDS=123456789
```

Restart the bot (`Ctrl+C`, then `python bot.py` again). Now **only you** can use
it. You can list several IDs comma-separated.

### 7. (Optional) Add threat-intel API keys

All free tiers are plenty for personal use. Add any you want to `.env`:

| Key | Where to get it |
|---|---|
| `VIRUSTOTAL_API_KEY` | virustotal.com → sign up → profile → **API key** |
| `SHODAN_API_KEY` | account.shodan.io → **account** page |
| `ABUSEIPDB_API_KEY` | abuseipdb.com → account → **API** |
| `HIBP_API_KEY` | haveibeenpwned.com/API/Key (paid — only for `/pwned` email search) |

Commands whose key is missing simply tell you which variable to set — nothing
crashes. `/cve` and `/pwnedpw` need no keys at all.

---

## 🗂️ Project structure

```
bot.py                # Entry point: wires commands → handlers, starts polling
config.py             # Loads secrets & settings from .env
scope.py              # Rules-of-engagement loader + is_in_scope() gate
store.py              # JSON-backed persistence for /watch monitors
handlers/
  common.py           #   Shared: access control, rate limiting, logging, formatting
  osint.py            #   /dns /whois /headers /subs
  tls.py              #   /tls  (+ cert helper reused by the monitor)
  threatintel.py      #   /vt /shodan /abuseip /cve
  breach.py           #   /pwnedpw /pwned
  recon.py            #   /scope /portscan  (scope-gated; scan helper reused by monitor)
  monitor.py          #   /watch /watches /unwatch + the background job
scope.yaml.example    # Template for your authorized targets
.env.example          # Template for secrets
requirements.txt
```

### How a command flows

1. `bot.py` registers `CommandHandler("dns", osint.dns_lookup)` — "when someone
   types `/dns`, call this function."
2. The function is decorated with `@restricted` (checks your ID + rate limit)
   and often `@require_args` (validates input).
3. Active commands additionally call `is_in_scope(target)` before touching the
   target.
4. Network work runs async (or in a thread), and the reply is edited in place so
   you see "🔎 working…" then the result.

---

## 🧱 Robustness & security built in

- **Global error handler** — any unhandled exception in any command is caught
  and logged; the bot never crashes from one bad command.
- **Per-user rate limiting** — 20 commands / 60 seconds per user (tunable in
  `handlers/common.py`).
- **Telegram ID allowlist** — only IDs in `ALLOWED_USER_IDS` can run anything.
- **Scope gate** — active commands refuse any target not in `scope.yaml`, and
  the port monitor re-checks scope on every cycle.
- **Graceful degradation** — missing API keys produce a helpful message, not a
  crash.
- **Secrets never committed** — `.env`, `scope.yaml`, and `watches.json` are
  gitignored.
- **Full audit log** — every command invocation is written to `logs/bot.log`.

---

## ➕ Extending it (add your own command)

Adding a command takes three steps. Example — a `/ping` command:

```python
# in handlers/osint.py
@restricted
@require_args(1, "Usage: /ping <host>")
async def ping(update, context):
    host = context.args[0]
    # ... do work ...
    await update.effective_message.reply_text(f"pong: {host}")
```

```python
# in bot.py, inside main()
app.add_handler(CommandHandler("ping", osint.ping))
```

Then add a line to `HELP_TEXT`. That's it. For **active** commands, call
`is_in_scope(target, load_scope())` first and refuse if it returns `False`.

---

## 🖥️ Running it 24/7

For the monitoring to keep alerting, the bot needs to stay running. Options:

**systemd (Linux server):** create `/etc/systemd/system/secbot.service`:

```ini
[Unit]
Description=Security Ops Telegram Bot
After=network.target

[Service]
WorkingDirectory=/path/to/Telegram-bot
ExecStart=/path/to/Telegram-bot/.venv/bin/python bot.py
Restart=always
User=youruser

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now secbot
sudo journalctl -u secbot -f      # live logs
```

**Quick & dirty:** `tmux new -s bot` → `python bot.py` → detach with `Ctrl+b d`.

Run it on infrastructure **you** control (your VPS, your home server). Don't put
your token or scope on shared machines.

---

## 🧰 Troubleshooting

| Symptom | Fix |
|---|---|
| `TELEGRAM_BOT_TOKEN is not set` | Copy `.env.example` → `.env` and paste your BotFather token |
| Bot replies "No users are authorized yet" | Send `/myid`, add the ID to `ALLOWED_USER_IDS`, restart |
| `/portscan` says "not in scope" | Add the target to `scope.yaml` (copy from `scope.yaml.example` if missing) |
| `/watch` alerts never arrive | Ensure `pip install 'python-telegram-bot[job-queue]'` ran; bot must stay running |
| A threat-intel command says "not configured" | Add that API key to `.env` and restart |
| `/subs` or `/cve` times out | crt.sh and NVD rate-limit / can be slow — retry shortly |

---

## 🗺️ Roadmap ideas

- nmap integration for deep service/version detection
- Scheduled recurring reports
- Export scan results to a file
- DNS-change and new-subdomain monitoring

---

## 📜 Legal & ethics

This tool is for **authorized** security testing and defense only. You are
responsible for ensuring you have permission to test any target. The authors
accept no liability for misuse. When in doubt, get written authorization first.
