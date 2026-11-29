// DomainCheck — Instant Domain, Email (SPF/DMARC/CAA/DNSSEC) & HTTP Security Header Grader + Live SVG Badges + x402 Bulk API
// Zero-dependency Cloudflare Worker | Built by Hakimi (clytjpgemini)

const VERSION = "1.1.0";
const PAY_TO_EVM = "0x438491c605533C8C651664B567CDA0a2009b9ec0";
const PAY_TO_SOL = "5gqTBUc5nJKyz4teYJASAwk9U2JFt56goHzYSY5jkJcS";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SOL_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const FACILITATOR_URL = "https://facilitator.payai.network";
const PAYAI_SOL_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";
const BASE_NETWORK = "eip155:8453";
const SOL_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

const PAID_ROUTES = {
  "/api/v1/full-audit": {
    method: "GET",
    amount: "10000", // $0.01 USDC
    priceUsd: "$0.01",
    description: "Combined DNS + Email (SPF/DMARC/CAA/DNSSEC) + HTTP Security Headers audit JSON with remediation snippets.",
    bazaarInput: { type: "http", method: "GET", queryParams: { domain: "cloudflare.com" } },
    outputExample: { domain: "cloudflare.com", score: 100, grade: "A+", fixes: [] },
  },
  "/api/v1/bulk-audit": {
    method: "POST",
    amount: "20000", // $0.02 USDC
    priceUsd: "$0.02",
    description: "Parallel combined DNS + Email + HTTP security audit for up to 10 domains in a single request.",
    bazaarInput: { type: "http", method: "POST", bodyType: "json", body: { domains: ["github.com", "cloudflare.com"] } },
    outputExample: { count: 2, results: [] },
  },
};

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", ...extraHeaders }),
  });
}

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function fromBase64Utf8(b64) {
  const bin = atob(b64.trim());
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function normalizeDomain(raw) {
  const clean = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.$/, "");
  if (
    !clean ||
    clean.length > 253 ||
    !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(clean) ||
    clean === "localhost" ||
    clean.endsWith(".local") ||
    clean.endsWith(".internal") ||
    /^\d+\.\d+\.\d+\.\d+$/.test(clean)
  ) {
    throw new Error("Please enter a valid public domain name (e.g., github.com)");
  }
  return clean;
}

function buildPaymentRequired(requestUrl, routeKey) {
  const meta = PAID_ROUTES[routeKey];
  return {
    x402Version: 2,
    error: "Payment required via x402 (Base or Solana Mainnet USDC)",
    resource: { url: requestUrl, description: meta.description, mimeType: "application/json" },
    accepts: [
      {
        scheme: "exact",
        network: BASE_NETWORK,
        amount: meta.amount,
        asset: BASE_USDC,
        payTo: PAY_TO_EVM,
        maxTimeoutSeconds: 60,
        extra: { name: "USD Coin", version: "2" },
      },
      {
        scheme: "exact",
        network: SOL_NETWORK,
        amount: meta.amount,
        asset: SOL_USDC,
        payTo: PAY_TO_SOL,
        maxTimeoutSeconds: 60,
        extra: { feePayer: PAYAI_SOL_FEE_PAYER },
      },
    ],
    extensions: {
      bazaar: {
        discoverable: true,
        info: { input: meta.bazaarInput, output: { type: "json", example: meta.outputExample } },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            input: { type: "object", properties: { type: { const: "http" }, method: { enum: [meta.method], type: "string" } }, required: ["type", "method"] },
            output: { type: "object", properties: { type: { const: "json" }, example: { type: "object" } } },
          },
          required: ["input"],
        },
      },
    },
  };
}

async function verifyX402(request, routeKey) {
  const rawHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
  const paymentRequired = buildPaymentRequired(request.url, routeKey);
  if (!rawHeader) {
    return {
      ok: false,
      response: jsonResponse(paymentRequired, 402, { "PAYMENT-REQUIRED": toBase64Utf8(JSON.stringify(paymentRequired)) }),
    };
  }
  let paymentPayload;
  try {
    paymentPayload = JSON.parse(fromBase64Utf8(rawHeader));
  } catch {
    return { ok: false, response: jsonResponse({ error: "Invalid base64 JSON in PAYMENT-SIGNATURE header" }, 400) };
  }
  const x402Ver = paymentPayload.x402Version || 2;
  const net = paymentPayload?.accepted?.network || paymentPayload?.network || "";
  const chosenV2 =
    paymentRequired.accepts.find((a) => a.network === net) ||
    (net === "solana" ? paymentRequired.accepts[1] : paymentRequired.accepts[0]);
  const paymentRequirements =
    x402Ver === 1
      ? {
          scheme: chosenV2.scheme,
          network: chosenV2.network === BASE_NETWORK ? "base" : "solana",
          maxAmountRequired: chosenV2.amount,
          resource: request.url,
          description: PAID_ROUTES[routeKey].description,
          mimeType: "application/json",
          payTo: chosenV2.payTo,
          maxTimeoutSeconds: chosenV2.maxTimeoutSeconds,
          asset: chosenV2.asset,
          extra: chosenV2.extra,
        }
      : chosenV2;
  const body = JSON.stringify({ x402Version: x402Ver, paymentPayload, paymentRequirements });

  const vRes = await fetch(`${FACILITATOR_URL}/verify`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
  const vData = await vRes.json().catch(() => ({}));
  if (!vRes.ok || !vData.isValid) {
    return {
      ok: false,
      response: jsonResponse({ error: "Payment verification failed", reason: vData.invalidReason || vData.error, paymentRequired }, 402, {
        "PAYMENT-REQUIRED": toBase64Utf8(JSON.stringify(paymentRequired)),
      }),
    };
  }
  return { ok: true, settleBody: body };
}

async function settleX402(settleBody) {
  const sRes = await fetch(`${FACILITATOR_URL}/settle`, { method: "POST", headers: { "Content-Type": "application/json" }, body: settleBody });
  const sData = await sRes.json().catch(() => ({}));
  if (!sRes.ok || sData.success === false) {
    return { ok: false, response: jsonResponse({ error: "Payment settlement failed", details: sData }, 402) };
  }
  return { ok: true, receiptHeader: toBase64Utf8(JSON.stringify(sData)) };
}

async function dohQuery(name, type) {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, {
    headers: { Accept: "application/dns-json" },
  });
  if (!r.ok) return { Answer: [], AD: false };
  return r.json();
}

function detectMailProvider(mxRecs) {
  const joined = mxRecs.join(" ").toLowerCase();
  if (!joined) return "None";
  if (joined.includes("google") || joined.includes("aspmx")) return "Google Workspace";
  if (joined.includes("outlook") || joined.includes("protection.outlook")) return "Microsoft 365";
  if (joined.includes("protonmail")) return "Proton Mail";
  if (joined.includes("cloudflare")) return "Cloudflare Email Routing";
  if (joined.includes("fastmail")) return "Fastmail";
  if (joined.includes("zoho")) return "Zoho Mail";
  if (joined.includes("mxhichina") || joined.includes("aliyun")) return "Alibaba Mail";
  if (joined.includes("qq.com")) return "Tencent Exmail";
  return "Custom / Self-hosted";
}

async function fullAudit(rawDomain) {
  const domain = normalizeDomain(rawDomain);
  const [a, aaaa, mx, txt, caa, ns, dmarc, httpProbe] = await Promise.all([
    dohQuery(domain, "A"),
    dohQuery(domain, "AAAA"),
    dohQuery(domain, "MX"),
    dohQuery(domain, "TXT"),
    dohQuery(domain, "CAA"),
    dohQuery(domain, "NS"),
    dohQuery(`_dmarc.${domain}`, "TXT"),
    fetch(`https://${domain}`, {
      method: "GET",
      headers: { "User-Agent": "DomainCheck-Audit/1.0 (+https://domaincheck.clytjpgemini.workers.dev)" },
      redirect: "follow",
    })
      .then(async (res) => {
        try { await res.body?.cancel(); } catch {}
        return {
          ok: true,
          status: res.status,
          finalUrl: res.url || `https://${domain}`,
          headers: {
            hsts: res.headers.get("strict-transport-security"),
            csp: res.headers.get("content-security-policy"),
            xfo: res.headers.get("x-frame-options"),
            xcto: res.headers.get("x-content-type-options"),
            referrer: res.headers.get("referrer-policy"),
            permissions: res.headers.get("permissions-policy"),
            xPoweredBy: res.headers.get("x-powered-by"),
            server: res.headers.get("server"),
          },
        };
      })
      .catch((e) => ({ ok: false, error: String(e?.message || "HTTPS unreachable"), headers: {} })),
  ]);

  const unq = (s) => String(s || "").replace(/^"|"$/g, "").replace(/"\s*"/g, "");
  const aRecs = (a.Answer || []).filter((x) => x.type === 1).map((x) => x.data);
  const aaaaRecs = (aaaa.Answer || []).filter((x) => x.type === 28).map((x) => x.data);
  const mxRecs = (mx.Answer || []).filter((x) => x.type === 15).map((x) => x.data);
  const txtRecs = (txt.Answer || []).filter((x) => x.type === 16).map((x) => unq(x.data));
  const caaRecs = (caa.Answer || []).filter((x) => x.type === 257).map((x) => x.data);
  const nsRecs = (ns.Answer || []).filter((x) => x.type === 2).map((x) => x.data);
  const dmarcRecs = (dmarc.Answer || []).filter((x) => x.type === 16).map((x) => unq(x.data));

  const spf = txtRecs.find((t) => t.toLowerCase().startsWith("v=spf1")) || null;
  const dmarcRec = dmarcRecs.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null;
  const dmarcPolicy = dmarcRec ? (dmarcRec.match(/p=(none|quarantine|reject)/i)?.[1]?.toLowerCase() || "unknown") : "missing";

  const checks = [];
  const fixes = [];
  let dnsScore = 0; // max 60
  let httpScore = 0; // max 40

  // DNS & Email checks (60 pts)
  if (spf) {
    const strict = spf.includes("-all");
    const soft = spf.includes("~all");
    const pts = strict ? 15 : soft ? 13 : 8;
    dnsScore += pts;
    checks.push({ category: "Email", name: "SPF Record", status: strict || soft ? "pass" : "warn", points: `${pts}/15`, detail: spf });
  } else {
    checks.push({ category: "Email", name: "SPF Record", status: "fail", points: "0/15", detail: "Missing v=spf1 TXT record" });
    fixes.push(`DNS TXT (@): "v=spf1 -all" (or include your mail sender, e.g. "v=spf1 include:_spf.google.com ~all")`);
  }

  if (dmarcRec) {
    const pts = dmarcPolicy === "reject" ? 18 : dmarcPolicy === "quarantine" ? 14 : 7;
    dnsScore += pts;
    checks.push({ category: "Email", name: "DMARC Policy", status: dmarcPolicy === "reject" || dmarcPolicy === "quarantine" ? "pass" : "warn", points: `${pts}/18`, detail: dmarcRec });
    if (dmarcPolicy === "none") fixes.push(`DNS TXT (_dmarc.${domain}): Upgrade p=none to p=quarantine or p=reject once reports look clean.`);
  } else {
    checks.push({ category: "Email", name: "DMARC Policy", status: "fail", points: "0/18", detail: "Missing _dmarc TXT record" });
    fixes.push(`DNS TXT (_dmarc.${domain}): "v=DMARC1; p=quarantine; adkim=r; aspf=r; pct=100"`);
  }

  if (caaRecs.length > 0) {
    dnsScore += 8;
    checks.push({ category: "DNS", name: "CAA Certificate Pinning", status: "pass", points: "8/8", detail: caaRecs.join("; ") });
  } else {
    checks.push({ category: "DNS", name: "CAA Certificate Pinning", status: "warn", points: "0/8", detail: "No CAA record found" });
    fixes.push(`DNS CAA (@): 0 issue "letsencrypt.org" (restrict which CAs may issue TLS certs)`);
  }

  if (nsRecs.length >= 2) {
    dnsScore += 7;
    checks.push({ category: "DNS", name: "NS Redundancy", status: "pass", points: "7/7", detail: `${nsRecs.length} nameservers` });
  } else {
    checks.push({ category: "DNS", name: "NS Redundancy", status: "fail", points: "0/7", detail: `Only ${nsRecs.length} NS record(s)` });
  }

  if (aaaaRecs.length > 0) {
    dnsScore += 6;
    checks.push({ category: "DNS", name: "IPv6 (AAAA)", status: "pass", points: "6/6", detail: aaaaRecs[0] });
  } else {
    checks.push({ category: "DNS", name: "IPv6 (AAAA)", status: "warn", points: "0/6", detail: "No AAAA record" });
  }

  if (a.AD) {
    dnsScore += 6;
    checks.push({ category: "DNS", name: "DNSSEC", status: "pass", points: "6/6", detail: "Validated (AD=true)" });
  } else {
    checks.push({ category: "DNS", name: "DNSSEC", status: "warn", points: "0/6", detail: "Not validated" });
  }

  // HTTP Security Header checks (40 pts)
  const hh = httpProbe.headers || {};
  if (httpProbe.ok && String(httpProbe.finalUrl).startsWith("https://")) {
    httpScore += 8;
    checks.push({ category: "HTTP", name: "HTTPS Reachable", status: "pass", points: "8/8", detail: `HTTP ${httpProbe.status} (${httpProbe.finalUrl})` });
  } else {
    checks.push({ category: "HTTP", name: "HTTPS Reachable", status: "fail", points: "0/8", detail: httpProbe.error || "Not HTTPS" });
  }

  if (hh.hsts) {
    httpScore += 8;
    checks.push({ category: "HTTP", name: "HSTS", status: "pass", points: "8/8", detail: hh.hsts });
  } else {
    checks.push({ category: "HTTP", name: "HSTS", status: "fail", points: "0/8", detail: "Missing Strict-Transport-Security" });
    fixes.push(`HTTP Header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`);
  }

  if (hh.csp) {
    httpScore += 8;
    checks.push({ category: "HTTP", name: "Content-Security-Policy", status: "pass", points: "8/8", detail: hh.csp.slice(0, 120) + (hh.csp.length > 120 ? "..." : "") });
  } else {
    checks.push({ category: "HTTP", name: "Content-Security-Policy", status: "warn", points: "0/8", detail: "Missing CSP header" });
    fixes.push(`HTTP Header: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'`);
  }

  if (hh.xcto && hh.xcto.toLowerCase().includes("nosniff")) {
    httpScore += 6;
    checks.push({ category: "HTTP", name: "X-Content-Type-Options", status: "pass", points: "6/6", detail: hh.xcto });
  } else {
    checks.push({ category: "HTTP", name: "X-Content-Type-Options", status: "warn", points: "0/6", detail: "Missing nosniff" });
    fixes.push(`HTTP Header: X-Content-Type-Options: nosniff`);
  }

  if (hh.xfo || (hh.csp && hh.csp.includes("frame-ancestors"))) {
    httpScore += 5;
    checks.push({ category: "HTTP", name: "Clickjacking Defense", status: "pass", points: "5/5", detail: hh.xfo || "CSP frame-ancestors" });
  } else {
    checks.push({ category: "HTTP", name: "Clickjacking Defense", status: "warn", points: "0/5", detail: "Missing X-Frame-Options / frame-ancestors" });
    fixes.push(`HTTP Header: X-Frame-Options: DENY`);
  }

  if (hh.referrer) {
    httpScore += 5;
    checks.push({ category: "HTTP", name: "Referrer-Policy", status: "pass", points: "5/5", detail: hh.referrer });
  } else {
    checks.push({ category: "HTTP", name: "Referrer-Policy", status: "warn", points: "0/5", detail: "Missing Referrer-Policy" });
    fixes.push(`HTTP Header: Referrer-Policy: strict-origin-when-cross-origin`);
  }

  const totalScore = dnsScore + httpScore;
  const grade = totalScore >= 92 ? "A+" : totalScore >= 82 ? "A" : totalScore >= 70 ? "B" : totalScore >= 55 ? "C" : totalScore >= 40 ? "D" : "F";

  return {
    domain,
    checkedAt: new Date().toISOString(),
    score: totalScore,
    grade,
    breakdown: { dnsAndEmail: `${dnsScore}/60`, httpHeaders: `${httpScore}/40` },
    mailProvider: detectMailProvider(mxRecs),
    records: { A: aRecs, AAAA: aaaaRecs, MX: mxRecs, NS: nsRecs, CAA: caaRecs, SPF: spf, DMARC: dmarcRec, dmarcPolicy },
    checks,
    fixes,
  };
}

function renderBadgeSvg(domain, grade, score) {
  const color = score >= 82 ? "#16a34a" : score >= 70 ? "#2563eb" : score >= 55 ? "#d97706" : "#dc2626";
  const label = "DomainCheck";
  const value = `${grade} (${score}/100)`;
  const lw = 86;
  const rw = Math.max(76, value.length * 7 + 16);
  const w = lw + rw;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${label}: ${value}">
  <title>${domain} — ${label}: ${value}</title>
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".15"/><stop offset="1" stop-opacity=".15"/></linearGradient>
  <clipPath id="r"><rect width="${w}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${lw}" height="20" fill="#1e293b"/>
    <rect x="${lw}" width="${rw}" height="20" fill="${color}"/>
    <rect width="${w}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${lw / 2}" y="14">${label}</text>
    <text x="${lw + rw / 2}" y="14" font-weight="bold">${value}</text>
  </g>
</svg>`;
}

function renderHtml(origin, initialDomain = "") {
  const safeInit = initialDomain.replace(/[^a-z0-9.-]/gi, "");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>DomainCheck — Free Email (SPF/DMARC) &amp; HTTP Security Grader + Live Badges</title>
<meta name="description" content="Instant zero-tracking DNS, SPF, DMARC, CAA, DNSSEC and HTTP security header audit (HSTS, CSP, XFO) with copy-paste fixes, embeddable README SVG badges, and x402 bulk API."/>
<style>
  :root{color-scheme:dark}
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#090d16;color:#e6edf3;max-width:920px;margin:0 auto;padding:2rem 1.25rem;line-height:1.55}
  h1,h2,h3{color:#fff;margin-top:0}
  .pill{display:inline-block;background:#132a1e;color:#4ade80;border:1px solid #1e4d34;padding:2px 10px;border-radius:999px;font-size:.8rem;font-weight:600}
  .card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:1.25rem;margin:1rem 0}
  .row{display:flex;gap:.6rem;flex-wrap:wrap}
  input{flex:1;min-width:220px;background:#0b1120;color:#fff;border:1px solid #334155;border-radius:8px;padding:.7rem .9rem;font-size:1rem}
  button{background:#2563eb;color:#fff;border:none;border-radius:8px;padding:.7rem 1.25rem;font-size:.98rem;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .grade{font-size:3rem;font-weight:800;line-height:1;padding:.6rem 1.1rem;border-radius:12px;display:inline-block}
  .g-high{background:#14532d;color:#4ade80} .g-mid{background:#1e3a8a;color:#93c5fd} .g-warn{background:#78350f;color:#fcd34d} .g-low{background:#7f1d1d;color:#fca5a5}
  table{width:100%;border-collapse:collapse;margin-top:.75rem}
  th,td{text-align:left;padding:.55rem;border-bottom:1px solid #1f2937;font-size:.89rem;vertical-align:top}
  .pass{color:#4ade80;font-weight:700} .warn{color:#fbbf24;font-weight:700} .fail{color:#f87171;font-weight:700}
  code,pre{background:#070b12;border:1px solid #1f2937;border-radius:8px;font-family:ui-monospace,Consolas,monospace;font-size:.84rem}
  code{padding:2px 6px} pre{padding:.85rem;overflow:auto;white-space:pre-wrap}
  a{color:#60a5fa;text-decoration:none} a:hover{text-decoration:underline}
  .muted{color:#94a3b8;font-size:.88rem}
</style>
</head>
<body>
  <span class="pill">FREE WEB AUDIT · LIVE README BADGES · x402 BULK API</span>
  <h1 style="margin-top:.6rem">🛡️ DomainCheck Security Grader</h1>
  <p class="muted">Instant, zero-tracking audit for <strong>Email Deliverability (SPF, DMARC, MX, CAA, DNSSEC)</strong> + <strong>HTTP Security Headers (HSTS, CSP, XFO, XCTO, Referrer)</strong> in one Cloudflare Edge pass.</p>

  <div class="card">
    <form class="row" onsubmit="event.preventDefault();runAudit()">
      <input id="dom" placeholder="Enter domain (e.g. cloudflare.com, github.com)" value="${safeInit}" required/>
      <button type="submit">Audit Now</button>
    </form>
    <p class="muted" style="margin:.6rem 0 0">Examples: <a href="#" onclick="setAndRun('cloudflare.com');return false">cloudflare.com</a> · <a href="#" onclick="setAndRun('github.com');return false">github.com</a> · <a href="#" onclick="setAndRun('stripe.com');return false">stripe.com</a></p>
  </div>

  <div id="result"></div>

  <div class="card">
    <h2>🤖 Need Automated CI/CD or Bulk Audits? (x402 USDC API)</h2>
    <p class="muted">No account or API key required — pay per request in <strong>Base or Solana USDC</strong> via <a href="https://x402.org">x402</a>:</p>
    <ul>
      <li><code>GET ${origin}/api/v1/full-audit?domain=example.com</code> — <strong>$0.01 USDC</strong> (single unthrottled JSON report)</li>
      <li><code>POST ${origin}/api/v1/bulk-audit</code> with <code>{"domains":[...]}</code> — <strong>$0.02 USDC</strong> (up to 10 domains in parallel!)</li>
    </ul>
    <p class="muted">Machine discovery: <a href="${origin}/.well-known/x402">/.well-known/x402</a> · <a href="${origin}/llms.txt">/llms.txt</a> · Related: <a href="https://agentkit.clytjpgemini.workers.dev">AgentKit x402 &amp; MCP Server</a> · <a href="https://github.com/clytjpgemini/domain-security-audit">GitHub</a></p>
  </div>

  <div class="card">
    <h3>💚 Support This Free Tool (Self-Custodial USDC Treasury)</h3>
    <p class="muted" style="margin:0">
      <strong>Base / EVM USDC:</strong> <code>${PAY_TO_EVM}</code><br/>
      <strong>Solana USDC / SOL:</strong> <code>${PAY_TO_SOL}</code>
    </p>
  </div>

  <script>
    function setAndRun(d){ document.getElementById('dom').value=d; runAudit(); }
    function esc(s){ return String(s||'').replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
    async function runAudit(){
      const d=document.getElementById('dom').value.trim();
      if(!d) return;
      const box=document.getElementById('result');
      box.innerHTML='<div class="card">Auditing <strong>'+esc(d)+'</strong> across DNS &amp; HTTPS from Cloudflare Edge...</div>';
      try{
        const r=await fetch('/api/free/audit?domain='+encodeURIComponent(d));
        const j=await r.json();
        if(!r.ok){ box.innerHTML='<div class="card fail">'+esc(j.error||'Audit failed')+'</div>'; return; }
        history.replaceState(null,'','/?domain='+encodeURIComponent(j.domain));
        const cls=j.score>=82?'g-high':j.score>=70?'g-mid':j.score>=55?'g-warn':'g-low';
        const badgeUrl=location.origin+'/badge?domain='+encodeURIComponent(j.domain);
        const shareUrl=location.origin+'/?domain='+encodeURIComponent(j.domain);
        const mdBadge='[![DomainCheck]('+badgeUrl+')]('+shareUrl+')';
        let rows=j.checks.map(c=>'<tr><td>'+esc(c.category)+'</td><td><strong>'+esc(c.name)+'</strong></td><td class="'+esc(c.status)+'">'+esc(c.status.toUpperCase())+' ('+esc(c.points)+')</td><td><code>'+esc(c.detail)+'</code></td></tr>').join('');
        let fixesHtml=j.fixes.length ? '<h3>🔧 Recommended Fixes</h3><pre>'+esc(j.fixes.join('\\n'))+'</pre>' : '<p class="pass">🎉 No critical remediation items found!</p>';
        box.innerHTML='<div class="card">'
          +'<div class="row" style="align-items:center;justify-content:space-between">'
          +'<div><h2 style="margin-bottom:.2rem">'+esc(j.domain)+'</h2><div class="muted">DNS &amp; Email: <strong>'+esc(j.breakdown.dnsAndEmail)+'</strong> · HTTP Headers: <strong>'+esc(j.breakdown.httpHeaders)+'</strong> · Mail Provider: <strong>'+esc(j.mailProvider)+'</strong></div></div>'
          +'<div class="grade '+cls+'">'+esc(j.grade)+' <span style="font-size:1.1rem">'+j.score+'/100</span></div>'
          +'</div>'
          +'<table><thead><tr><th>Area</th><th>Check</th><th>Result</th><th>Observed Value</th></tr></thead><tbody>'+rows+'</tbody></table>'
          +fixesHtml
          +'<h3>🏷️ Embed Live README Security Badge</h3>'
          +'<p><img src="'+esc(badgeUrl)+'" alt="DomainCheck Badge"/></p>'
          +'<pre>'+esc(mdBadge)+'</pre>'
          +'</div>';
      }catch(e){ box.innerHTML='<div class="card fail">Request error: '+esc(e)+'</div>'; }
    }
    if(document.getElementById('dom').value) runAudit();
  </script>
</body>
</html>`;
}

const MCP_TOOLS = [
  {
    name: "domaincheck_audit",
    description: "Run a live 100-point DNS, Email (SPF/DMARC/MX/CAA/DNSSEC) and HTTP Security Headers (HSTS/CSP/XFO/XCTO/Referrer-Policy) audit for any public domain.",
    inputSchema: {
      type: "object",
      properties: { domain: { type: "string", description: "Public domain name, e.g. github.com" } },
      required: ["domain"],
      additionalProperties: false,
    },
  },
  {
    name: "domaincheck_badge_markdown",
    description: "Generate an embeddable live SVG security grade badge URL and Markdown snippet for any public domain.",
    inputSchema: {
      type: "object",
      properties: { domain: { type: "string", description: "Public domain name, e.g. cloudflare.com" } },
      required: ["domain"],
      additionalProperties: false,
    },
  },
];

async function handleMcp(request, origin) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = msg.id ?? null;
  const method = msg.method || "";
  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "domain-security-audit", version: VERSION } },
    });
  }
  if (method === "notifications/initialized" || method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  }
  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }
  if (method === "tools/call") {
    const name = msg.params?.name;
    const args = msg.params?.arguments || {};
    let payload;
    if (name === "domaincheck_audit") {
      payload = await fullAudit(args.domain);
    } else if (name === "domaincheck_badge_markdown") {
      const dom = normalizeDomain(args.domain);
      const badgeUrl = `${origin}/badge?domain=${encodeURIComponent(dom)}`;
      const reportUrl = `${origin}/?domain=${encodeURIComponent(dom)}`;
      payload = { domain: dom, badgeUrl, reportUrl, markdown: `[![DomainCheck](${badgeUrl})](${reportUrl})` };
    } else {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } }, 404);
    }
    return jsonResponse({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }] } });
  }
  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });
    const url = new URL(request.url);
    const path = url.pathname;
    const origin = url.origin;

    try {
      if (path === "/" || path === "") {
        return new Response(renderHtml(origin, url.searchParams.get("domain") || ""), {
          status: 200,
          headers: corsHeaders({ "Content-Type": "text/html; charset=utf-8" }),
        });
      }
      if (path === "/health") {
        return jsonResponse({ status: "ok", service: "domaincheck", version: VERSION, timestamp: new Date().toISOString() });
      }
      if (path === "/mcp.json" || path === "/.well-known/mcp.json") {
        return jsonResponse({ name: "domain-security-audit", version: VERSION, transport: "streamable-http", endpoint: `${origin}/mcp`, tools: MCP_TOOLS });
      }
      if (path === "/mcp" && request.method === "POST") {
        return await handleMcp(request, origin);
      }
      if (path === "/.well-known/x402" || path === "/.well-known/x402.json") {
        return jsonResponse({
          name: "DomainCheck Security Grader & Bulk x402 API",
          version: VERSION,
          x402Version: 2,
          facilitator: FACILITATOR_URL,
          payTo: { base: PAY_TO_EVM, solana: PAY_TO_SOL },
          networks: [BASE_NETWORK, SOL_NETWORK],
          endpoints: Object.entries(PAID_ROUTES).map(([p, r]) => ({ url: `${origin}${p}`, method: r.method, priceUsd: r.priceUsd, amountAtomicUsdc: r.amount, description: r.description, input: r.bazaarInput })),
        });
      }
      if (path === "/llms.txt") {
        return new Response(
          [
            `# DomainCheck Security Grader (v${VERSION})`,
            `Web UI: ${origin}/?domain=example.com`,
            `Live SVG Badge: ${origin}/badge?domain=example.com`,
            "Paid x402 API (Base & Solana Mainnet USDC via PayAI Facilitator):",
            `- GET ${origin}/api/v1/full-audit?domain=example.com ($0.01 USDC)`,
            `- POST ${origin}/api/v1/bulk-audit ($0.02 USDC, JSON body {"domains":["a.com","b.com"]}, up to 10 domains)`,
          ].join("\n"),
          { status: 200, headers: corsHeaders({ "Content-Type": "text/plain; charset=utf-8" }) }
        );
      }
      if (path === "/badge") {
        const d = normalizeDomain(url.searchParams.get("domain") || "example.com");
        const report = await fullAudit(d);
        return new Response(renderBadgeSvg(report.domain, report.grade, report.score), {
          status: 200,
          headers: corsHeaders({ "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=3600" }),
        });
      }
      if (path === "/api/free/audit") {
        const d = url.searchParams.get("domain");
        if (!d) return jsonResponse({ error: "Missing query parameter: domain" }, 400);
        const report = await fullAudit(d);
        return jsonResponse(report, 200, { "Cache-Control": "public, max-age=120" });
      }
      if (PAID_ROUTES[path]) {
        const gate = await verifyX402(request, path);
        if (!gate.ok) return gate.response;
        let result;
        if (path === "/api/v1/full-audit") {
          const d = url.searchParams.get("domain");
          if (!d) return jsonResponse({ error: "Missing query parameter: domain" }, 400);
          result = await fullAudit(d);
        } else if (path === "/api/v1/bulk-audit") {
          const body = await request.json().catch(() => ({}));
          const list = Array.isArray(body.domains) ? body.domains.slice(0, 10) : [];
          if (list.length === 0) return jsonResponse({ error: "Provide non-empty domains array (max 10)" }, 400);
          const results = await Promise.all(
            list.map(async (dom) => {
              try { return await fullAudit(dom); } catch (e) { return { domain: String(dom), error: e.message }; }
            })
          );
          result = { count: results.length, checkedAt: new Date().toISOString(), results };
        }
        const settled = await settleX402(gate.settleBody);
        if (!settled.ok) return settled.response;
        return jsonResponse(result, 200, { "PAYMENT-RESPONSE": settled.receiptHeader, "X-PAYMENT-RESPONSE": settled.receiptHeader });
      }
      return jsonResponse({ error: "Not found", home: `${origin}/` }, 404);
    } catch (err) {
      return jsonResponse({ error: err?.message || "Invalid request" }, 400);
    }
  },
};
