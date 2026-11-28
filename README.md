# 🛡️ DomainCheck — Free Email (SPF/DMARC) & HTTP Security Grader + Live README Badges

Instant, zero-tracking security audit combining **DNS & Email Deliverability** (`SPF`, `DMARC`, `MX`, `CAA`, `IPv6`, `DNSSEC`) and **HTTP Security Headers** (`HTTPS`, `HSTS`, `CSP`, `X-Content-Type-Options`, `Clickjacking`, `Referrer-Policy`) in one Cloudflare Edge pass.

🌐 **Try it live**: https://domaincheck.clytjpgemini.workers.dev  
🏷️ **Embed a live SVG grade badge in your README**:

```markdown
[![DomainCheck](https://domaincheck.clytjpgemini.workers.dev/badge?domain=github.com)](https://domaincheck.clytjpgemini.workers.dev/?domain=github.com)
```

## Features

- **All-in-One 100-Point Security Grade (`A+` to `F`)**: 60 pts DNS & Email + 40 pts HTTP Security Headers.
- **Actionable Copy-Paste Fixes**: Generates exact DNS TXT/CAA records and HTTP security headers for any failing check.
- **Live Embeddable SVG Badges**: `GET /badge?domain=yourdomain.com` (edge-cached 1h).
- **Zero-API-Key Bulk Automation via x402 (`Base` & `Solana` Mainnet USDC)**:
  - `GET /api/v1/full-audit?domain=example.com` (`$0.01 USDC`)
  - `POST /api/v1/bulk-audit` with `{"domains": ["a.com", "b.com"]}` (`$0.02 USDC`, up to 10 domains in parallel)
- **Zero Dependencies**: Single Cloudflare Workers ES Module (`worker.js`), sub-500ms global latency.

## Machine Discovery

- `/.well-known/x402` — x402 v2 payment & endpoint manifest
- `/llms.txt` — LLM / AI agent discovery card
- Related: [AgentKit x402 Edge API & MCP Server](https://github.com/clytjpgemini/agentkit-x402)

License: MIT
