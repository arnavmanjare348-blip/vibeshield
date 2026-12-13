---
name: vibeshield
description: Hide .env secrets from AI coding agents in OS Keychain and run static + live pre-launch security audits on Next.js, FastAPI, Express, Supabase, and Stripe apps before finishing a task. Use whenever the user asks to secure secrets, audit code before launch, check API auth/CORS/webhooks, or verify launch readiness.
---

# vibeshield Security & Secret Cloaking Skill

Use `vibeshield` to prevent secret leaks and catch security vulnerabilities in AI-generated web and API backends.

## When to Run
1. **Before reading or modifying `.env` files:** Ensure secrets are cloaked with shadow tokens (`vs_cloak_<hash>`).
2. **Before finishing any backend, auth, payment/webhook, or deployment task:** Run a security audit and fix all `CRITICAL` and `HIGH` findings.

## Execution Steps

### 1. Check & Cloak Secrets
If a `.env` file exists with plaintext credentials, run:
```bash
uvx --from git+https://github.com/arnavmanjare348-blip/vibeshield.git vibeshield cloak
```

### 2. Run Pre-Launch Security Scan
If the `vibeshield` MCP server is connected, call `vibeshield_scan`. Otherwise, run the CLI scanner with JSON output:
```bash
uvx --from git+https://github.com/arnavmanjare348-blip/vibeshield.git vibeshield scan --json
```
*(If a local dev server is running, add `--probe http://localhost:3000` to check live headers and unauthenticated endpoints.)*

### 3. Remediate Findings
1. Prioritize `CRITICAL` findings (`PUBLIC_SECRET_EXPOSURE`, `MISSING_STRIPE_SIGNATURE`, `SQL_INJECTION`), followed by `HIGH` (`MISSING_AUTH_CHECK`, `WILDCARD_CORS`, missing rate limits).
2. Patch the affected files directly.
3. Re-run `vibeshield scan` until the Launch Readiness Score reaches Grade A/B with zero `CRITICAL` issues.
