# Security Ops Telegram Bot

A modular Telegram bot for authorized security work — OSINT, reconnaissance,
and (scope-gated) active scanning. Built for pentesters, CTF players, and
blue-teamers who want a toolkit in their pocket.

> ⚠️ **Authorized use only.** Active commands (scanning/probing) only run
> against targets listed in your `scope.yaml` — your own assets, lab machines,
> CTF boxes, or client assets you've been authorized to test. That file is
> your rules-of-engagement record. Passive OSINT uses only public data.

## Features

**Passive OSINT** (public data, no scope needed)
- `/dns <domain>` — A/AAAA/MX/NS/TXT records
- `/whois <domain>` — registration details
- `/headers <url>` — HTTP headers + a security-header audit
- `/subs <domain>` — subdomain enumeration via Certificate Transparency logs
- `/tls <host[:port]>` — TLS cert inspection (issuer, SANs, expiry, self-signed)

**Threat intel** (public APIs, no scope needed)
- `/vt <hash|ip|domain>` — VirusTotal reputation (needs `VIRUSTOTAL_API_KEY`)
- `/shodan <ip>` — Shodan host info (needs `SHODAN_API_KEY`)
- `/abuseip <ip>` — AbuseIPDB reputation (needs `ABUSEIPDB_API_KEY`)
- `/cve <CVE-ID>` — NVD CVE details (no key required)

**Active recon** (requires target in `scope.yaml`)
- `/scope` — list authorized targets
- `/portscan <host> [ports]` — TCP connect scan with banner grabbing
  (`22,80,443` or `1-1000`); shows the service/banner on each open port

**Utility**
- `/myid` — your Telegram user ID (for the allowlist)
- `/help` — command reference

## Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure secrets
cp .env.example .env
#    Edit .env: paste your @BotFather token into TELEGRAM_BOT_TOKEN

# 3. Define your authorized targets
cp scope.yaml.example scope.yaml
#    Edit scope.yaml: add the engagements you're authorized to test

# 4. Run
python bot.py
```

On first run, DM your bot `/myid`, copy the number into `ALLOWED_USER_IDS`
in `.env`, and restart. Only listed IDs can use the bot.

## Project layout

```
bot.py              # entry point — wires commands to handlers
config.py           # loads secrets from .env
scope.py            # rules-of-engagement loader + is_in_scope()
handlers/
  common.py         #   access control, logging, formatting
  osint.py          #   passive OSINT commands
  recon.py          #   active, scope-gated commands
scope.yaml.example  # template for your authorized targets
.env.example        # template for secrets
```

## Extending it

Each command is a small async function in a `handlers/` module, registered in
`bot.py`. To add one: write the function, decorate with `@restricted` (and
`@require_args` if it takes input), and add a `CommandHandler` line in `main()`.
Active commands should call `is_in_scope()` before touching a target.

## Robustness

- **Global error handler** — any unhandled exception in a command is logged;
  the bot never crashes from a bad command.
- **Per-user rate limiting** — 20 commands / 60s per user (tunable in
  `handlers/common.py`).
- **Telegram ID allowlist** — only listed users can run anything.
- Every command invocation is logged to `logs/bot.log`.

## Roadmap

- Breach check (HaveIBeenPwned)
- Background monitoring + alerts (cert expiry, new open ports, DNS changes)
```

## Security notes

- `.env` and `scope.yaml` are gitignored — secrets and target lists never
  get committed.
- Every command invocation is logged to `logs/bot.log`.
- The bot is single-user-gated by Telegram ID; run it on infrastructure you
  control.
