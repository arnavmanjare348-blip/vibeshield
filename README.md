# vibeshield

# vibeshield

**Let AI build your app. Not steal your secrets.**

> Your AI coding agent should be able to build your app without inheriting your secrets.

[![CI](https://github.com/arnavmanjare348-blip/vibeshield/actions/workflows/ci.yml/badge.svg)](https://github.com/arnavmanjare348-blip/vibeshield/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/release/python-312/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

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

**From PyPI (recommended):**
```bash
# Install from PyPI
pip install vibeshield

# Or try instantly with uvx (no install needed)
uvx vibeshield --help
```

**Or from source (GitHub):**
```bash
# Install from GitHub
pip install git+https://github.com/arnavmanjare348-blip/vibeshield.git
# or
pip install -e .

# Or try instantly with uvx from GitHub
uvx --from git+https://github.com/arnavmanjare348-blip/vibeshield.git vibeshield --help
```

**Then in your project:**
```bash
# 1. Initialize vibeshield (creates .gitignore, .cursorignore, .opencodeignore)
vibeshield init

# 2. Cloak your secrets (run once per project)
vibeshield cloak

# 3. Run your dev server with real secrets injected (auto-redacted output)
vibeshield run -- npm run dev

# 4. Scan for vulnerabilities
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
╚═══════════════════════════════════════════════════════════════╝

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

## Threat Model & Scope

### What vibeshield protects against

| Threat | How vibeshield mitigates |
|--------|--------------------------|
| **Passive LLM context ingestion** | `.env` rewritten with shadow tokens (`vs_cloak_<hash>`); real secrets stored in OS Keychain or encrypted vault (`~/.vibeshield/vault.enc`). AI agents reading the repo see only opaque tokens. |
| **Git secret commits** | `vibeshield init` adds `.env`, `.env.*`, `.vibeshield/`, `*.enc` to `.gitignore`, `.cursorignore`, `.opencodeignore`. Prevents accidental commits. |
| **Stdout/stderr log leaks** | `vibeshield run -- <cmd>` injects real secrets into the subprocess environment, then redacts any secret values from stdout/stderr in real-time (`vs_cloak_REDACTED`). |
| **Pre-launch app vulnerabilities** | Static scan (regex + AST) catches 9 vulnerability classes across Next.js, React, FastAPI, Express, Supabase, Convex, Stripe. Live `localhost` probe checks security headers and unauthenticated endpoints. |
| **MCP server self-audit** | AI agents can call `vibeshield_scan` / `vibeshield_cloak_status` via stdio MCP to self-audit before finishing a task. |

### Boundaries

| What vibeshield does | What vibeshield does NOT do |
|----------------------|-----------------------------|
| Protects against **passive file reads** by AI agents, editors, and CI logs | Does NOT protect against **host-level arbitrary code execution** — if an attacker can run code on your machine, they can extract secrets from memory |
| Protects **at-rest** secrets in `.env` and repo files | Does NOT protect secrets **in memory** of running processes beyond stdout/stderr redaction |
| Encrypts vault with PBKDF2 (100k iterations) + Fernet | Does NOT replace a full secrets manager (Vault, AWS Secrets Manager, etc.) for production workloads |
| Redacts stdout/stderr in real-time | Does NOT prevent malicious subprocesses from exfiltrating via network/DNS |

**Use vibeshield as a developer hygiene layer** — it raises the bar for accidental leaks. For production secrets, pair with a dedicated secrets manager.

---

## Installation

**Quick install (PyPI):**
```bash
# From PyPI (when published)
pip install vibeshield

# Or zero-clone with uvx
uvx vibeshield --help
```

**From source (GitHub):**
```bash
git clone https://github.com/arnavmanjare348-blip/vibeshield
cd vibeshield
pip install -e .

# Or zero-clone with uvx
uvx --from git+https://github.com/arnavmanjare348-blip/vibeshield.git vibeshield --help
```

**Requirements:** Python 3.12+, OS Keychain (macOS/Windows) or Linux with `secretstorage`

---

## Commands Reference

| Command | Description |
|---------|-------------|
| `vibeshield init [path] [--cloak]` | Initialize project: creates `.gitignore`, `.cursorignore`, `.opencodeignore`; optionally runs `cloak` |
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

## MCP Server for AI Coding Agents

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
```

---

## License

MIT — build secure, ship fast.

---

**Built for indie developers who vibe-code but don't want to vibe-leak.** 🛡️