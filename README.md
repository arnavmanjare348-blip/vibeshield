# vibeshield

> **Hide `.env` secrets from AI coding agents + audit vibe-coded apps in 1 command.**

[![PyPI](https://img.shields.io/pypi/v/vibeshield?color=06b6d4)](https://pypi.org/project/vibeshield/)
[![Python](https://img.shields.io/pypi/pyversions/vibeshield?color=06b6d4)](https://pypi.org/project/vibeshield/)
[![License](https://img.shields.io/github/license/arnavmanjare348-blip/vibeshield?color=06b6d4)](LICENSE)

---

## Why vibeshield?

You're shipping fast. AI writes your code. But who's checking the security?

- **AI agents leak secrets** — they read your `.env`, paste keys into generated code, commit them
- **Vibe-coded apps skip auth** — "it works on my machine" ships without auth checks, rate limits, signature verification
- **No time for security reviews** — you need instant feedback, not a 2-week pentest

**vibeshield does two things:**

| Feature | What it solves |
|---------|----------------|
| **Secret Cloaking** | Moves real secrets from `.env` → OS Keychain/encrypted vault. Rewrites `.env` with deterministic shadow tokens (`vs_cloak_<hash>`). AI agents see only useless tokens. |
| **Pre-Launch Scanner** | Static analysis (regex + AST) for Next.js, React, FastAPI, Express, Supabase, Convex, Stripe. Catches 9 vulnerability classes. Live `localhost` probe for headers & unauthenticated endpoints. **Launch Readiness Score 0–100**. |

---

## Quickstart

```bash
# 1. Install
pip install -e .

# 2. Cloak your secrets (run once per project)
vibeshield cloak

# 3. Run your dev server with real secrets injected (auto-redacted output)
vibeshield run -- npm run dev

# 4. Scan for vulnerabilities
vibeshield scan

# 5. See fix prompts & copy to clipboard
vibeshield scan --fix-prompts --copy
```

### Example Output

```
$ vibeshield scan
╔══════════════════════════════════════════════════════════════╗
║  🛡️  vibeshield                                             ║
║                                                              ║
║  Launch Readiness Score: 42/100  (Grade F)                  ║
║  ████████████░░░░░░░░░░░░░░░░░░░░░░░  42%                    ║
╚══════════════════════════════════════════════════════════════╝

🔐  Secrets      ████████░░░░░░░░░░░░  40%
🔑  Auth         ██████████░░░░░░░░░░  50%
⚡  Rate Limits  ████████████░░░░░░░░  60%
🛡️  Headers      ██████████████░░░░░  70%
🪝  Webhooks     ████████████████░░  80%
💉  Injection    ██████████████████  100%

┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity        ┃ Rule                        ┃ File:Line               ┃ CWE     ┃ Summary                 ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 🔴 CRITICAL     │ PUBLIC_SECRET_EXPOSURE      │ page.tsx:1              │ CWE-798 │ Secret keys found in    │
│                 │                             │                         │         │ NEXT_PUBLIC_*, VITE_*   │
├─────────────────┼─────────────────────────────┼─────────────────────────┼─────────┼─────────────────────────┤
│ 🔴 CRITICAL     │ MISSING_STRIPE_SIGNATURE    │ webhook.ts:7            │ CWE-345 │ Stripe webhook missing  │
│                 │                             │                         │         │ signature verification  │
├─────────────────┼─────────────────────────────┼─────────────────────────┼─────────┼─────────────────────────┤
│ 🟠 HIGH         │ MISSING_AUTH_CHECK          │ api/users/route.ts:1    │ CWE-306 │ API route missing       │
│                 │                             │                         │         │ authentication          │
└─────────────────┴─────────────────────────────┴─────────────────────────┴─────────┴─────────────────────────┘

🔴 2 CRITICAL  🟠 1 HIGH  🟡 0 MEDIUM  •  3 total findings

Recommendations:
  1. URGENT: Fix 2 critical issue(s) immediately - secrets exposed, missing auth, or unverified webhooks
  2. Address 1 high-severity issue(s) - missing rate limits, trusting client IDs, CORS misconfig
  3. Run 'vibeshield scan --probe http://localhost:3000' to test live endpoints
  4. Use 'vibeshield cloak' to manage secrets before deploying
  5. Add vibeshield to CI/CD pipeline for continuous scanning
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         vibeshield                              │
├──────────────────────┬──────────────────────────────────────────┤
│  Secret Cloaking     │  Pre-Launch Scanner                      │
│  ─────────────────   │  ─────────────────                       │
│  • Keyring / Vault   │  • Framework Detection                   │
│  • Shadow Tokens     │  • 9 Static Rules (Regex + AST)          │
│  • run_with_secrets  │  • Live localhost Probe                  │
│  • Redaction         │  • Launch Readiness Score (0-100)        │
├──────────────────────┼──────────────────────────────────────────┤
│  Interfaces                                                     │
│  ───────────                                                   │
│  • CLI (Typer + Rich)                                         │
│  • MCP Server (stdio) for AI Coding Agents                     │
└──────────────────────┴──────────────────────────────────────────┘
```

---

## Features

### Secret Cloaking
```bash
# Before: .env has real secrets
OPENAI_API_KEY=sk-abc123...
STRIPE_SECRET=sk_live_xyz789...

# After vibeshield cloak:
OPENAI_API_KEY=vs_cloak_a1b2c3d4
STRIPE_SECRET=vs_cloak_e5f6g7h8

# Real values stored in OS Keychain (macOS/Windows) or ~/.vibeshield/vault.enc (Linux/headless)
```

```bash
# Run anything with real secrets in memory only
vibeshield run -- python my_script.py
vibeshield run -- npm run dev
vibeshield run -- uvicorn main:app
```

- **Deterministic tokens** — same secret = same shadow token (idempotent)
- **Auto-redaction** — stdout/stderr streamed with real values replaced by `vs_cloak_REDACTED`
- **Uncloak anytime** — `vibeshield uncloak` restores `.env` for CI/deploy
- **Status check** — `vibeshield status` shows protected keys

### Security Scanner (9 Rule Categories)

| Category | Rules | Severity |
|----------|-------|----------|
| **Secrets** | `PUBLIC_SECRET_EXPOSURE`, `BUNDLE_SECRET_EXPOSURE`, `HARDCODED_SECRET` | CRITICAL |
| **Auth** | `MISSING_AUTH_CHECK`, `TRUSTING_CLIENT_ID` | HIGH |
| **Rate Limits** | `MISSING_RATE_LIMIT` (OpenAI, Anthropic, etc.) | HIGH |
| **Headers** | `MISSING_CSP`, `MISSING_HSTS`, `WILDCARD_CORS_CREDENTIALS` | HIGH/MED |
| **Webhooks** | `MISSING_STRIPE_SIGNATURE` | CRITICAL |
| **Injection** | `SQL_INJECTION_RISK`, `SQL_INJECTION_AST` | HIGH |

### Live Probe
```bash
vibeshield scan --probe http://localhost:3000
```
Checks security headers (CSP, HSTS, X-Frame-Options, etc.) and hits common `/api/*` endpoints to find unauthenticated routes.

### AI Fix Prompts
```bash
vibeshield scan --fix-prompts --copy
```
Prints copy-pasteable fix prompts for every finding. Use `--copy` to put the top fix in your clipboard.

### MCP Server for AI Coding Agents
```bash
vibeshield mcp
```
Exposes two tools via stdio MCP:
- `vibeshield_scan(path?, probe_url?)` → full report JSON
- `vibeshield_cloak_status(env_path?)` → cloaked keys

**OpenCode config:**
```json
{
  "mcp": {
    "servers": {
      "vibeshield": {
        "command": "vibeshield",
        "args": ["mcp"]
      }
    }
  }
}
```

**Claude Code (`claude_desktop_config.json`):**
```json
{
  "mcpServers": {
    "vibeshield": {
      "command": "vibeshield",
      "args": ["mcp"]
    }
  }
}
```

Now your AI agent can self-audit before finishing a task:
> "Run `vibeshield_scan` on the current project and fix any CRITICAL findings."

---

## Demo

```bash
# Try it on the intentionally vulnerable sample app
vibeshield scan scripts/demo_vuln_app --fix-prompts
```

The demo app (`scripts/demo_vuln_app/`) contains:
- **Next.js** (`nextjs-app/`) — public env exposure, missing auth, trusting client IDs, no rate limiting, missing Stripe signature
- **FastAPI** (`fastapi-app/`) — wildcard CORS, SQL injection, hardcoded secrets, missing auth, no rate limiting, missing Stripe signature

---

## Installation

```bash
# From PyPI (when published)
pip install vibeshield

# Or from source
git clone https://github.com/arnavmanjare348-blip/vibeshield
cd vibeshield
pip install -e .
```

**Requirements:** Python 3.12+, OS Keychain (macOS/Windows) or Linux with `secretstorage`

---

## Commands Reference

| Command | Description |
|---------|-------------|
| `vibeshield cloak` | Move `.env` secrets to keyring/vault, rewrite with shadow tokens |
| `vibeshield uncloak` | Restore real values from vault to `.env` |
| `vibeshield run -- <cmd>` | Spawn subprocess with real secrets injected, redacted output |
| `vibeshield scan [path]` | Static security scan (add `--probe URL` for live check) |
| `vibeshield scan --fix-prompts` | Print AI fix prompts in terminal |
| `vibeshield scan --copy` | Copy top fix prompt to clipboard |
| `vibeshield scan --json` | Output JSON report |
| `vibeshield scan --sarif` | Output SARIF for CI integration |
| `vibeshield scan --save` | Save `vibeshield-report.json` + `.sarif` |
| `vibeshield status` | Show cloaked `.env` keys and shadow tokens |
| `vibeshield mcp` | Start MCP server for AI coding agents |

---

## CI/CD Integration

```yaml
# .github/workflows/security.yml
- name: Security Scan
  run: |
    pip install vibeshield
    vibeshield scan --sarif > vibeshield.sarif
    # Upload to GitHub Code Scanning, etc.
```

```bash
# Or in your deploy script
vibeshield uncloak          # Restore real secrets for build
npm run build               # Build with real env vars
vibeshield cloak            # Re-cloak after deploy
```

---

## How It Works

### Cloaking Flow
```
.env (real secrets)
    │
    ▼ vibeshield cloak
┌─────────────────────────────────────┐
│  OS Keychain (preferred)            │
│  ~/.vibeshield/vault.enc (fallback) │
└─────────────────────────────────────┘
    │
    ▼ .env rewritten
NEXT_PUBLIC_KEY=vs_cloak_<sha256>
    │
    ▼ vibeshield run -- <cmd>
┌─────────────────────────────────────┐
│  Real secrets injected into env     │
│  stdout/stderr redacted live        │
└─────────────────────────────────────┘
```

### Scanning Flow
```
Project root
    │
    ▼ Framework Detection (package.json, imports, config)
    ▼ Static Rules (Regex + AST) on each file
    ▼ Optional: Live Probe (httpx → localhost)
    ▼ Score Calculation (severity-weighted)
    ▼ Report: Score + Grade + Findings + AI Fix Prompts
```

---

## Contributing

```bash
# Run tests
pytest -v

# Lint
ruff check .
mypy vibeshield

# Build dashboard (if adding UI back later)
cd dashboard && npm run build
```

---

## License

MIT — build secure, ship fast.

---

**Built for indie developers who vibe-code but don't want to vibe-leak.** 🛡️