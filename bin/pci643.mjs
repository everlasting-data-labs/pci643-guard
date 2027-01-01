#!/usr/bin/env node
/**
 * PCI643 Guard — Zero-Dependency PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 CLI
 * Brand: Everlasting Data Labs / Everlasting Studio
 * License: MIT
 *
 * Commands:
 *   pci643 scan  --url <url> [--out baseline.json] [--csv inventory.csv] [--sarif [results.sarif]] [--no-probe] [--allow-localhost]
 *   pci643 init  --url <url> --out baseline.json [--csv inventory.csv] [--sarif [results.sarif]] [--allow-localhost]
 *   pci643 check --url <url> --baseline baseline.json [--fail-on critical|high|warn] [--sarif [results.sarif]] [--webhook <url>] [--json] [--allow-localhost]
 *   pci643 diff  --baseline a.json --current b.json [--fail-on critical|high|warn] [--sarif [results.sarif]] [--json]
 *
 * Exit codes:
 *   0 = PASS (no tamper above --fail-on threshold)
 *   1 = TAMPER_DETECTED (unauthorized script, hash mutation, SRI tamper, or security header change)
 *   2 = Usage / SSRF / Network / Parse error
 */

import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const VERSION = "1.1.0";
const USER_AGENT = `PCI643-Guard-CLI/${VERSION} (+https://pci643.cuhuuhoang.com)`;
const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
const HELP_URI = "https://pci643.cuhuuhoang.com/docs.html";

const MONITORED_HEADER_KEYS = [
  "content-security-policy",
  "content-security-policy-report-only",
  "strict-transport-security",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "x-content-type-options",
  "reporting-endpoints",
  "cross-origin-opener-policy",
];

const CRITICAL_SECURITY_HEADERS = new Set([
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
]);

const NON_EXECUTABLE_TYPES = new Set([
  "application/ld+json",
  "application/json",
  "importmap",
  "speculationrules",
  "text/template",
  "text/html",
  "text/x-template",
  "text/plain",
  "application/octet-stream",
]);

const VENDOR_RULES = [
  { pattern: /(^|\.)stripe\.(com|network)$/i, category: "payment-processor", vendor: "Stripe", dynamicSriExempt: true, justification: "Authorized PSP payment tokenization SDK (Stripe)." },
  { pattern: /(^|\.)adyen\.com$|(^|\.)adyenpayments\.com$/i, category: "payment-processor", vendor: "Adyen", dynamicSriExempt: true, justification: "Authorized PSP tokenization & 3DS2 SDK (Adyen)." },
  { pattern: /(^|\.)braintreegateway\.com$|(^|\.)braintreepayments\.com$/i, category: "payment-processor", vendor: "Braintree", dynamicSriExempt: true, justification: "Authorized PSP Hosted Fields SDK (Braintree)." },
  { pattern: /(^|\.)paypal\.com$|(^|\.)paypalobjects\.com$/i, category: "payment-processor", vendor: "PayPal", dynamicSriExempt: true, justification: "Authorized PSP checkout SDK (PayPal)." },
  { pattern: /(^|\.)polar\.sh$/i, category: "payment-processor", vendor: "Polar.sh", dynamicSriExempt: true, justification: "Authorized Merchant-of-Record checkout SDK (Polar.sh)." },
  { pattern: /(^|\.)creem\.io$/i, category: "payment-processor", vendor: "Creem.io", dynamicSriExempt: true, justification: "Authorized Merchant-of-Record checkout SDK (Creem.io)." },
  { pattern: /(^|\.)squarecdn\.com$|(^|\.)squareup\.com$/i, category: "payment-processor", vendor: "Square", dynamicSriExempt: true, justification: "Authorized PSP Web Payments SDK (Square)." },
  { pattern: /(^|\.)paddle\.com$|(^|\.)paddlecdn\.com$/i, category: "payment-processor", vendor: "Paddle", dynamicSriExempt: true, justification: "Authorized Merchant-of-Record checkout SDK (Paddle)." },
  { pattern: /(^|\.)checkout\.com$/i, category: "payment-processor", vendor: "Checkout.com", dynamicSriExempt: true, justification: "Authorized PSP card tokenization SDK (Checkout.com)." },
  { pattern: /^cdnjs\.cloudflare\.com$|^cdn\.jsdelivr\.net$|^unpkg\.com$|^ajax\.googleapis\.com$|^code\.jquery\.com$/i, category: "known-cdn", vendor: "Public Static CDN", dynamicSriExempt: false, justification: "Static frontend library CDN (requires SHA-384 SRI)." },
  { pattern: /(^|\.)googletagmanager\.com$/i, category: "analytics-tracker", vendor: "Google Tag Manager", dynamicSriExempt: false, justification: "PENDING REVIEW — Tag manager on payment page can inject nested scripts." },
  { pattern: /(^|\.)google-analytics\.com$|(^|\.)facebook\.net$|(^|\.)hotjar\.com$|(^|\.)fullstory\.com$|(^|\.)clarity\.ms$|(^|\.)segment\.com$|(^|\.)mixpanel\.com$|(^|\.)intercom\.io$|(^|\.)hubspot\.com$/i, category: "analytics-tracker", vendor: "Analytics / Marketing Tracker", dynamicSriExempt: false, justification: "PENDING REVIEW — Third-party tracker on payment route; remove or justify." },
];

export const SARIF_RULES = [
  {
    id: "PCI-DSS-6.4.3-UNAUTHORIZED-SCRIPT-ADDED",
    name: "UnauthorizedPaymentScriptAdded",
    shortDescription: { text: "Unauthorized payment-page script added (PCI-DSS v4.0.1 Req 6.4.3)" },
    fullDescription: { text: "A script not present in the approved pci643-baseline/v1 inventory was detected on the payment page. PCI-DSS v4.0.1 Req 6.4.3 requires every payment-page script to be explicitly authorized with written business justification." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "error" },
    properties: { tags: ["security", "pci-dss", "pci-dss-6.4.3", "magecart"], precision: "high", "security-severity": "9.1" },
  },
  {
    id: "PCI-DSS-11.6.1-SCRIPT-HASH-MODIFIED",
    name: "PaymentScriptHashModified",
    shortDescription: { text: "Payment-page script cryptographic hash mutated (PCI-DSS v4.0.1 Req 11.6.1)" },
    fullDescription: { text: "The SHA-384/SHA-256 integrity digest of an authorized payment-page script changed unexpectedly compared to the signed baseline, indicating possible Magecart or supply-chain tampering." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "error" },
    properties: { tags: ["security", "pci-dss", "pci-dss-11.6.1", "tamper"], precision: "high", "security-severity": "9.5" },
  },
  {
    id: "PCI-DSS-6.4.3-SCRIPT-SRI-CHANGED",
    name: "PaymentScriptSriChanged",
    shortDescription: { text: "Payment-page script SRI integrity attribute modified or stripped (PCI-DSS Req 6.4.3)" },
    fullDescription: { text: "The declared Subresource Integrity (SRI) attribute on a payment-page script was modified or removed compared to the approved baseline." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "error" },
    properties: { tags: ["security", "pci-dss", "pci-dss-6.4.3", "sri"], precision: "high", "security-severity": "8.2" },
  },
  {
    id: "PCI-DSS-6.4.3-SRI-MISMATCH",
    name: "PaymentScriptSriMismatch",
    shortDescription: { text: "Declared SRI hash does not match live script bytes (PCI-DSS Req 6.4.3)" },
    fullDescription: { text: "The live bytes fetched for an external payment-page script do not match the declared SHA-384/SHA-256 Subresource Integrity attribute." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "error" },
    properties: { tags: ["security", "pci-dss", "pci-dss-6.4.3", "sri"], precision: "high", "security-severity": "9.3" },
  },
  {
    id: "PCI-DSS-6.4.3-MISSING-SRI",
    name: "PaymentScriptMissingSri",
    shortDescription: { text: "Third-party payment-page script missing Subresource Integrity (PCI-DSS Req 6.4.3)" },
    fullDescription: { text: "A static third-party script loaded on the payment page lacks an integrity attribute (SHA-384 SRI). Add SHA-384 SRI + crossorigin=\"anonymous\" or document a CSP compensating control." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "warning" },
    properties: { tags: ["security", "pci-dss", "pci-dss-6.4.3", "sri"], precision: "high", "security-severity": "6.5" },
  },
  {
    id: "PCI-DSS-6.4.3-UNVERIFIED-SCRIPT",
    name: "UnverifiedThirdPartyScript",
    shortDescription: { text: "Unverified third-party or tracker script on payment page (PCI-DSS Req 6.4.3)" },
    fullDescription: { text: "An analytics tracker or unrecognized third-party script was detected on the payment route. Remove unnecessary scripts or document written business justification per PCI-DSS Req 6.4.3." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "warning" },
    properties: { tags: ["security", "pci-dss", "pci-dss-6.4.3"], precision: "high", "security-severity": "7.2" },
  },
  {
    id: "PCI-DSS-6.4.3-SCRIPT-REMOVED",
    name: "PaymentScriptRemoved",
    shortDescription: { text: "Previously inventoried payment-page script removed (PCI-DSS Req 6.4.3)" },
    fullDescription: { text: "A script previously recorded in the baseline inventory is no longer loaded on the payment page. Update the baseline if this removal was intentional." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "note" },
    properties: { tags: ["security", "pci-dss", "pci-dss-6.4.3"], precision: "high", "security-severity": "2.0" },
  },
  {
    id: "PCI-DSS-11.6.1-SECURITY-HEADER-REMOVED",
    name: "SecurityHeaderRemoved",
    shortDescription: { text: "Security-impacting HTTP response header removed (PCI-DSS v4.0.1 Req 11.6.1)" },
    fullDescription: { text: "A monitored security-impacting HTTP header (such as Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, or X-Content-Type-Options) was stripped from the payment-page response." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "error" },
    properties: { tags: ["security", "pci-dss", "pci-dss-11.6.1", "headers"], precision: "high", "security-severity": "8.6" },
  },
  {
    id: "PCI-DSS-11.6.1-SECURITY-HEADER-MODIFIED",
    name: "SecurityHeaderModified",
    shortDescription: { text: "Security-impacting HTTP response header modified (PCI-DSS v4.0.1 Req 11.6.1)" },
    fullDescription: { text: "A monitored security-impacting HTTP response header changed compared to the authorized baseline. Verify the change ticket and re-baseline if intentional." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "warning" },
    properties: { tags: ["security", "pci-dss", "pci-dss-11.6.1", "headers"], precision: "high", "security-severity": "6.2" },
  },
  {
    id: "PCI-DSS-11.6.1-SECURITY-HEADER-ADDED",
    name: "SecurityHeaderAdded",
    shortDescription: { text: "Security-impacting HTTP response header added (PCI-DSS v4.0.1 Req 11.6.1)" },
    fullDescription: { text: "A new monitored HTTP security header appeared on the payment-page response. Record the updated header in your authorized baseline." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "note" },
    properties: { tags: ["security", "pci-dss", "pci-dss-11.6.1", "headers"], precision: "high", "security-severity": "1.0" },
  },
  {
    id: "PCI-DSS-11.6.1-MISSING-SECURITY-HEADER",
    name: "MissingSecurityHeader",
    shortDescription: { text: "Critical payment-page HTTP security header missing (PCI-DSS v4.0.1 Req 11.6.1)" },
    fullDescription: { text: "A critical security-impacting HTTP response header (CSP, HSTS, X-Frame-Options, or X-Content-Type-Options) is missing from the payment page." },
    helpUri: HELP_URI,
    defaultConfiguration: { level: "warning" },
    properties: { tags: ["security", "pci-dss", "pci-dss-11.6.1", "headers"], precision: "high", "security-severity": "6.8" },
  },
];

const CHANGE_CODE_TO_SARIF_RULE = {
  UNAUTHORIZED_SCRIPT_ADDED: "PCI-DSS-6.4.3-UNAUTHORIZED-SCRIPT-ADDED",
  SCRIPT_HASH_MODIFIED: "PCI-DSS-11.6.1-SCRIPT-HASH-MODIFIED",
  SCRIPT_SRI_CHANGED: "PCI-DSS-6.4.3-SCRIPT-SRI-CHANGED",
  SCRIPT_REMOVED: "PCI-DSS-6.4.3-SCRIPT-REMOVED",
  SECURITY_HEADER_REMOVED: "PCI-DSS-11.6.1-SECURITY-HEADER-REMOVED",
  SECURITY_HEADER_MODIFIED: "PCI-DSS-11.6.1-SECURITY-HEADER-MODIFIED",
  SECURITY_HEADER_ADDED: "PCI-DSS-11.6.1-SECURITY-HEADER-ADDED",
};

function severityToSarifLevel(severity) {
  const s = String(severity || "").toLowerCase();
  if (s === "critical" || s === "high") return "error";
  if (s === "warning" || s === "warn") return "warning";
  return "note";
}

function normalizeArtifactUri(filePath) {
  if (!filePath) return "pci643-baseline.json";
  const rel = path.isAbsolute(filePath) ? path.relative(process.cwd(), filePath) : filePath;
  const cleaned = rel.replace(/\\/g, "/").replace(/^(\.\/)+/, "").replace(/^\/+/, "");
  if (!cleaned || cleaned.startsWith("..")) {
    return path.basename(filePath) || "pci643-baseline.json";
  }
  return cleaned;
}

export function buildSarifFromDiff(diff, { targetUrl, artifactPath = "pci643-baseline.json", baselineFingerprint = "" } = {}) {
  const artifactUri = normalizeArtifactUri(artifactPath);
  const results = (diff.changes || []).map((c) => {
    const ruleId = CHANGE_CODE_TO_SARIF_RULE[c.code] || "PCI-DSS-11.6.1-SECURITY-HEADER-MODIFIED";
    const level = severityToSarifLevel(c.severity);
    const details = [];
    if (c.before) details.push(`before=${c.before}`);
    if (c.after) details.push(`after=${c.after}`);
    const detailSuffix = details.length > 0 ? ` (${details.join(", ")})` : "";
    const fpSeed = `${ruleId}|${targetUrl || ""}|${c.subject || ""}|${c.code || ""}`;
    return {
      ruleId,
      level,
      message: {
        text: `[PCI-DSS v4.0.1 Req ${c.requirement}] ${c.code} on ${c.subject}: ${c.summary}${detailSuffix}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1 },
          },
          logicalLocations: [
            {
              name: String(c.subject || "payment-page"),
              fullyQualifiedName: String(targetUrl || c.subject || "payment-page"),
              kind: "resource",
            },
          ],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: sha256Hex(fpSeed),
      },
      properties: {
        requirement: c.requirement,
        changeCode: c.code,
        severity: c.severity,
        targetUrl: targetUrl || null,
        baselineFingerprint: baselineFingerprint || null,
      },
    };
  });

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PCI643 Guard",
            informationUri: "https://pci643.cuhuuhoang.com",
            version: VERSION,
            rules: SARIF_RULES,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: diff.checkedAt || new Date().toISOString(),
          },
        ],
        results,
      },
    ],
  };
}

export function buildSarifFromScan(snapshot, { artifactPath = "pci643-baseline.json" } = {}) {
  const artifactUri = normalizeArtifactUri(artifactPath);
  const targetUrl = snapshot.finalUrl || snapshot.targetUrl || "payment-page";
  const results = [];

  for (const s of snapshot.scripts || []) {
    if (s.executionScope !== "executable") continue;
    const subj = s.kind === "external" && s.src ? s.src : `${s.id} (inline)`;
    if (s.sriStatus === "mismatch") {
      results.push({
        ruleId: "PCI-DSS-6.4.3-SRI-MISMATCH",
        level: "error",
        message: { text: `[PCI-DSS v4.0.1 Req 6.4.3] SRI_MISMATCH on ${subj}: Declared SRI integrity does not match live script bytes.` },
        locations: [
          {
            physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: 1 } },
            logicalLocations: [{ name: subj, fullyQualifiedName: targetUrl, kind: "resource" }],
          },
        ],
        partialFingerprints: { primaryLocationLineHash: sha256Hex(`PCI-DSS-6.4.3-SRI-MISMATCH|${targetUrl}|${subj}`) },
      });
    } else if (s.kind === "external" && s.category !== "first-party" && s.sriStatus === "missing") {
      results.push({
        ruleId: "PCI-DSS-6.4.3-MISSING-SRI",
        level: "warning",
        message: { text: `[PCI-DSS v4.0.1 Req 6.4.3] MISSING_SRI on ${subj}: Third-party script lacks SHA-384 Subresource Integrity.` },
        locations: [
          {
            physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: 1 } },
            logicalLocations: [{ name: subj, fullyQualifiedName: targetUrl, kind: "resource" }],
          },
        ],
        partialFingerprints: { primaryLocationLineHash: sha256Hex(`PCI-DSS-6.4.3-MISSING-SRI|${targetUrl}|${subj}`) },
      });
    }

    if (s.category === "analytics-tracker" || s.category === "unverified-third-party") {
      results.push({
        ruleId: "PCI-DSS-6.4.3-UNVERIFIED-SCRIPT",
        level: s.category === "analytics-tracker" ? "error" : "warning",
        message: { text: `[PCI-DSS v4.0.1 Req 6.4.3] ${s.category} script on ${subj}: ${s.businessJustification}` },
        locations: [
          {
            physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: 1 } },
            logicalLocations: [{ name: subj, fullyQualifiedName: targetUrl, kind: "resource" }],
          },
        ],
        partialFingerprints: { primaryLocationLineHash: sha256Hex(`PCI-DSS-6.4.3-UNVERIFIED-SCRIPT|${targetUrl}|${subj}`) },
      });
    }
  }

  for (const h of CRITICAL_SECURITY_HEADERS) {
    if (!snapshot.monitoredHeaders?.[h]) {
      results.push({
        ruleId: "PCI-DSS-11.6.1-MISSING-SECURITY-HEADER",
        level: "warning",
        message: { text: `[PCI-DSS v4.0.1 Req 11.6.1] Missing critical security header '${h}' on ${targetUrl}.` },
        locations: [
          {
            physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: 1 } },
            logicalLocations: [{ name: h, fullyQualifiedName: targetUrl, kind: "resource" }],
          },
        ],
        partialFingerprints: { primaryLocationLineHash: sha256Hex(`PCI-DSS-11.6.1-MISSING-SECURITY-HEADER|${targetUrl}|${h}`) },
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PCI643 Guard",
            informationUri: "https://pci643.cuhuuhoang.com",
            version: VERSION,
            rules: SARIF_RULES,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: snapshot.capturedAt || new Date().toISOString(),
          },
        ],
        results,
      },
    ],
  };
}

export function buildGitHubStepSummary(diff, current, { sarifPath = "" } = {}) {
  const target = current.finalUrl || current.targetUrl || "payment-page";
  const statusIcon = diff.verdict === "PASS" ? "PASS" : diff.verdict === "WARN" ? "WARN" : "TAMPER_DETECTED";
  const lines = [
    "## PCI643 Guard — PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 Check",
    "",
    "| Metric | Value |",
    "| :--- | :--- |",
    `| **Verdict** | \`${statusIcon}\` (Exit \`${diff.exitCode}\`) |`,
    `| **Target Payment Page** | \`${String(target).replace(/\|/g, "\\|")}\` |`,
    `| **Current Baseline Fingerprint** | \`${current.baselineFingerprint || "n/a"}\` |`,
    `| **Changes Summary** | ${diff.counts.totalChanges} total (${diff.counts.critical} critical, ${diff.counts.high} high, ${diff.counts.warning} warning, ${diff.counts.info} info) |`,
  ];
  if (sarifPath) {
    lines.push(`| **SARIF 2.1.0 Report** | \`${String(sarifPath).replace(/\|/g, "\\|")}\` |`);
  }
  lines.push("");

  if (diff.changes.length === 0) {
    lines.push("Zero unauthorized script additions, hash mutations, or security-impacting HTTP header changes detected.");
  } else {
    lines.push("### Detected Integrity Findings");
    lines.push("");
    lines.push("| Severity | Req | SARIF Rule | Change Code | Subject | Summary |");
    lines.push("| :--- | :--- | :--- | :--- | :--- | :--- |");
    for (const c of diff.changes) {
      const ruleId = CHANGE_CODE_TO_SARIF_RULE[c.code] || "PCI-DSS-11.6.1-SECURITY-HEADER-MODIFIED";
      lines.push(
        `| **${String(c.severity).toUpperCase()}** | Req ${c.requirement} | \`${ruleId}\` | \`${c.code}\` | \`${String(c.subject).replace(/\|/g, "\\|")}\` | ${String(c.summary).replace(/\|/g, "\\|")} |`
      );
    }
  }

  const badgeTarget = /^https?:\/\//i.test(String(target)) ? String(target) : "https://checkout.yourdomain.com/pay";
  const encodedTarget = encodeURIComponent(badgeTarget);
  lines.push("");
  lines.push("### Live PCI 6.4.3 Trust Badge");
  lines.push("");
  lines.push("```markdown");
  lines.push(
    `[![PCI 6.4.3](https://pci643.cuhuuhoang.com/api/badge.svg?url=${encodedTarget})](https://pci643.cuhuuhoang.com/?url=${encodedTarget})`
  );
  lines.push("```");
  lines.push("");
  lines.push(
    "> **Need an assessor-ready 5-Folder QSA Audit Binder (`.zip` with SAQ-A Rev 1 / FAQ 1588 Attestation, Req 12.3.1 TRA & `SHA256SUMS.txt`) or hourly cloud monitoring?** " +
      "Open **[PCI643 Guard Studio](https://pci643.cuhuuhoang.com/)** (`$59` QSA Evidence Pack · `$149` Multi-Client Agency Pack · `$19/mo` Pro Cloud Edge Cron) · " +
      "[Pricing](https://pci643.cuhuuhoang.com/pricing.html) · [Docs](https://pci643.cuhuuhoang.com/docs.html)"
  );
  lines.push("");
  return `${lines.join("\n")}\n`;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((x) => canonicalJson(x)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

function sha256Hex(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

function computeHashes(buf) {
  const b256 = crypto.createHash("sha256").update(buf).digest();
  const b384 = crypto.createHash("sha384").update(buf).digest();
  return {
    sha256: `sha256-${b256.toString("base64")}`,
    sha384: `sha384-${b384.toString("base64")}`,
    sha256Hex: b256.toString("hex"),
  };
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb") || lower.startsWith("ff")) return true;
    if (lower.startsWith("::ffff:")) return isPrivateIp(lower.slice(7));
    return false;
  }
  return true;
}

async function assertSafeUrl(rawUrl, allowLocalhost = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Blocked unsupported protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Blocked URL with embedded credentials.");
  }
  if (allowLocalhost) return parsed;

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    host === "localhost" ||
    host === "metadata.google.internal" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost")
  ) {
    throw new Error(`Blocked private/internal hostname: ${host} (pass --allow-localhost for local staging)`);
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error(`Blocked private IP: ${host}`);
    return parsed;
  }
  try {
    const records = await dns.lookup(host, { all: true });
    for (const r of records) {
      if (isPrivateIp(r.address)) {
        throw new Error(`Hostname ${host} resolved to private IP ${r.address}`);
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("private IP")) throw err;
  }
  return parsed;
}

async function safeFetchBytes(rawUrl, { allowLocalhost = false, maxBytes = 768 * 1024, timeoutMs = 8000 } = {}) {
  let current = (await assertSafeUrl(rawUrl, allowLocalhost)).toString();
  const maxRedirects = 5;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(current, {
        method: "GET",
        headers: { "User-Agent": USER_AGENT, Accept: "text/html,application/javascript,*/*;q=0.8" },
        redirect: "manual",
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) return { finalUrl: current, status: res.status, headers: res.headers, bytes: Buffer.alloc(0) };
      if (hop === maxRedirects) throw new Error("Too many redirects");
      current = (await assertSafeUrl(new URL(loc, current).toString(), allowLocalhost)).toString();
      continue;
    }
    const buf = Buffer.from(await res.arrayBuffer());
    const sliced = buf.byteLength > maxBytes ? buf.subarray(0, maxBytes) : buf;
    return { finalUrl: current, status: res.status, headers: res.headers, bytes: sliced, truncated: buf.byteLength > maxBytes };
  }
  throw new Error("Unexpected redirect termination");
}

function extractAttr(tag, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = re.exec(tag);
  return m ? (m[1] ?? m[2] ?? m[3] ?? "").trim() : null;
}

function classifyScope(typeAttr) {
  if (!typeAttr) return "executable";
  const norm = typeAttr.split(";")[0].trim().toLowerCase();
  if (!norm || ["text/javascript", "application/javascript", "application/ecmascript", "text/ecmascript", "module"].includes(norm)) {
    return "executable";
  }
  if (NON_EXECUTABLE_TYPES.has(norm) || norm.endsWith("+json") || norm.endsWith("+xml")) {
    return "data-block";
  }
  return "executable";
}

function registrableDomain(host) {
  const parts = host.toLowerCase().replace(/\.+$/, "").split(".");
  if (parts.length <= 2) return parts.join(".");
  const lastTwo = parts.slice(-2).join(".");
  if (/^(co|com|org|net|gov|edu)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) return parts.slice(-3).join(".");
  return lastTwo;
}

function classifyHost(scriptUrl, pageUrl) {
  let sh = "";
  let ph = "";
  try {
    sh = new URL(scriptUrl).hostname.toLowerCase();
    ph = new URL(pageUrl).hostname.toLowerCase();
  } catch {
    return { category: "unverified-third-party", vendor: null, dynamicSriExempt: false, authorizationStatus: "Pending Review", businessJustification: "Unparsed external script origin." };
  }
  if (sh === ph || registrableDomain(sh) === registrableDomain(ph)) {
    return { category: "first-party", vendor: "First-Party Application", dynamicSriExempt: false, authorizationStatus: "Authorized", businessJustification: "First-party checkout bundle controlled via CI/CD." };
  }
  for (const rule of VENDOR_RULES) {
    if (rule.pattern.test(sh)) {
      return {
        category: rule.category,
        vendor: rule.vendor,
        dynamicSriExempt: rule.dynamicSriExempt,
        authorizationStatus: rule.category === "payment-processor" ? "Authorized" : "Pending Review",
        businessJustification: rule.justification,
      };
    }
  }
  return {
    category: "unverified-third-party",
    vendor: null,
    dynamicSriExempt: false,
    authorizationStatus: "Pending Review",
    businessJustification: "PENDING REVIEW — Unverified third-party script; justify necessity or remove from payment page.",
  };
}

export function computeBaselineFingerprints(scripts, monitoredHeaders) {
  const canonicalScripts = scripts
    .filter((s) => s.executionScope === "executable")
    .map((s) => ({
      id: s.id,
      kind: s.kind,
      src: s.src ?? null,
      sha256: s.sha256 ?? null,
      sha384: s.sha384 ?? null,
      declaredIntegrity: s.declaredIntegrity ?? null,
    }))
    .sort((a, b) => {
      const k1 = `${a.id}|${a.sha384 ?? ""}|${a.sha256 ?? ""}`;
      const k2 = `${b.id}|${b.sha384 ?? ""}|${b.sha256 ?? ""}`;
      return k1 < k2 ? -1 : k1 > k2 ? 1 : 0;
    });

  const canonicalHeaders = {};
  for (const k of MONITORED_HEADER_KEYS) {
    const val = monitoredHeaders[k];
    canonicalHeaders[k] = typeof val === "string" && val.trim() ? val.trim() : null;
  }

  const scriptsFingerprint = `sha256:${sha256Hex(canonicalJson(canonicalScripts))}`;
  const headersFingerprint = `sha256:${sha256Hex(canonicalJson(canonicalHeaders))}`;
  const baselineFingerprint = `sha256:${sha256Hex(
    canonicalJson({ schema: "pci643-baseline/v1", scriptsFingerprint, headersFingerprint })
  )}`;
  return { scriptsFingerprint, headersFingerprint, baselineFingerprint };
}

export async function scanUrl(targetUrl, { probeExternal = true, allowLocalhost = false } = {}) {
  const page = await safeFetchBytes(targetUrl, { allowLocalhost });
  const html = page.bytes.toString("utf8").replace(/<!--[\s\S]*?-->/g, "");
  const pageOrigin = new URL(page.finalUrl).origin;

  const monitoredHeaders = {};
  for (const k of MONITORED_HEADER_KEYS) {
    const v = page.headers.get(k);
    monitoredHeaders[k] = v && v.trim() ? v.trim() : null;
  }

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  const scripts = [];
  const inlineCounter = new Map();
  let match;

  while ((match = scriptRe.exec(html)) !== null) {
    const openTag = `<script${match[1] ?? ""}>`;
    const body = match[2] ?? "";
    const typeAttr = extractAttr(openTag, "type");
    const executionScope = classifyScope(typeAttr);
    const rawSrc = extractAttr(openTag, "src");
    const declaredIntegrity = extractAttr(openTag, "integrity");

    if (rawSrc && rawSrc.trim()) {
      let resolved = rawSrc.trim();
      let origin = null;
      try {
        const u = new URL(rawSrc.trim(), page.finalUrl);
        u.hash = "";
        resolved = u.toString();
        origin = u.origin;
      } catch {
        // keep raw
      }
      const cls = classifyHost(resolved, page.finalUrl);
      let sha256 = null;
      let sha384 = null;
      let sriStatus = executionScope === "executable" ? (cls.dynamicSriExempt ? "dynamic-psp-exempt" : "missing") : "not-applicable";

      if (probeExternal && executionScope === "executable" && resolved.startsWith("http")) {
        try {
          const ext = await safeFetchBytes(resolved, { allowLocalhost, maxBytes: 256 * 1024, timeoutMs: 5000 });
          if (ext.status >= 200 && ext.status < 300 && ext.bytes.byteLength > 0) {
            const h = computeHashes(ext.bytes);
            sha256 = h.sha256;
            sha384 = h.sha384;
            if (declaredIntegrity) {
              const tokens = declaredIntegrity.split(/\s+/).filter(Boolean);
              sriStatus = tokens.some((t) => t === sha384 || t === sha256) ? "valid" : "mismatch";
            }
          }
        } catch {
          if (declaredIntegrity) sriStatus = "unverified-fetch";
        }
      }

      scripts.push({
        id: `ext:${resolved}`,
        kind: "external",
        executionScope,
        src: resolved,
        origin,
        category: cls.category,
        vendor: cls.vendor,
        sha256,
        sha384,
        declaredIntegrity,
        sriStatus,
        authorizationStatus: cls.authorizationStatus,
        businessJustification: cls.businessJustification,
        integrityMethod:
          sriStatus === "valid"
            ? "SHA-384 SRI Verified"
            : sriStatus === "dynamic-psp-exempt"
              ? "CSP Origin Pin + Req 11.6.1 Hash Monitor + PSP AOC"
              : "Baseline SHA-384 / Needs SRI",
      });
    } else if (body.trim()) {
      const h = computeHashes(Buffer.from(body, "utf8"));
      const cnt = (inlineCounter.get(h.sha256Hex) ?? 0) + 1;
      inlineCounter.set(h.sha256Hex, cnt);
      const id = cnt === 1 ? `inline:${h.sha256Hex.slice(0, 16)}` : `inline:${h.sha256Hex.slice(0, 16)}#${cnt}`;
      scripts.push({
        id,
        kind: "inline",
        executionScope,
        src: null,
        origin: pageOrigin,
        category: "first-party",
        vendor: executionScope === "executable" ? "First-Party Inline Script" : "Data Block",
        sha256: h.sha256,
        sha384: h.sha384,
        declaredIntegrity: null,
        sriStatus: "not-applicable",
        authorizationStatus: executionScope === "executable" ? "Pending Review" : "Authorized",
        businessJustification:
          executionScope === "executable"
            ? "Inline checkout script — document purpose and pin SHA-384 hash in CSP."
            : "Non-executable data block.",
        integrityMethod: executionScope === "executable" ? "CSP SHA-384 Inline Hash + Baseline Monitor" : "Non-Executable",
      });
    }
  }

  const fps = computeBaselineFingerprints(scripts, monitoredHeaders);
  return {
    schemaVersion: "pci643-baseline/v1",
    capturedAt: new Date().toISOString(),
    targetUrl,
    finalUrl: page.finalUrl,
    baselineFingerprint: fps.baselineFingerprint,
    scriptsFingerprint: fps.scriptsFingerprint,
    headersFingerprint: fps.headersFingerprint,
    monitoredHeaders,
    scripts,
  };
}

export function diffSnapshots(baseline, current) {
  const changes = [];
  const baseScripts = new Map(baseline.scripts.filter((s) => s.executionScope === "executable").map((s) => [s.id, s]));
  const currScripts = new Map(current.scripts.filter((s) => s.executionScope === "executable").map((s) => [s.id, s]));

  for (const [id, curr] of currScripts.entries()) {
    const prev = baseScripts.get(id);
    const subj = curr.kind === "external" && curr.src ? curr.src : `${curr.id} (inline)`;
    if (!prev) {
      changes.push({
        code: "UNAUTHORIZED_SCRIPT_ADDED",
        severity: "critical",
        requirement: "6.4.3",
        subject: subj,
        summary: `New unauthorized ${curr.kind} script detected (${curr.category}).`,
        before: null,
        after: curr.sha384 ?? curr.sha256 ?? id,
      });
      continue;
    }
    const pHash = prev.sha384 ?? prev.sha256;
    const cHash = curr.sha384 ?? curr.sha256;
    if (pHash && cHash && pHash !== cHash) {
      changes.push({
        code: "SCRIPT_HASH_MODIFIED",
        severity: "critical",
        requirement: "11.6.1",
        subject: subj,
        summary: "Script cryptographic integrity hash mutated since baseline!",
        before: pHash,
        after: cHash,
      });
    }
    if ((prev.declaredIntegrity ?? null) !== (curr.declaredIntegrity ?? null)) {
      changes.push({
        code: "SCRIPT_SRI_CHANGED",
        severity: prev.declaredIntegrity && !curr.declaredIntegrity ? "critical" : "high",
        requirement: "6.4.3",
        subject: subj,
        summary: "Declared SRI integrity attribute changed or removed.",
        before: prev.declaredIntegrity ?? "(none)",
        after: curr.declaredIntegrity ?? "(none)",
      });
    }
  }

  for (const [id, prev] of baseScripts.entries()) {
    if (!currScripts.has(id)) {
      changes.push({
        code: "SCRIPT_REMOVED",
        severity: "info",
        requirement: "6.4.3",
        subject: prev.kind === "external" && prev.src ? prev.src : `${prev.id} (inline)`,
        summary: "Previously inventoried script removed from payment page.",
        before: prev.sha384 ?? prev.sha256 ?? id,
        after: null,
      });
    }
  }

  for (const k of MONITORED_HEADER_KEYS) {
    const before = baseline.monitoredHeaders?.[k] ?? null;
    const after = current.monitoredHeaders?.[k] ?? null;
    if (before === after) continue;
    const isCrit = CRITICAL_SECURITY_HEADERS.has(k);
    if (before && !after) {
      changes.push({ code: "SECURITY_HEADER_REMOVED", severity: isCrit ? "critical" : "high", requirement: "11.6.1", subject: k, summary: `Header '${k}' removed!`, before, after: null });
    } else if (!before && after) {
      changes.push({ code: "SECURITY_HEADER_ADDED", severity: "info", requirement: "11.6.1", subject: k, summary: `Header '${k}' added.`, before: null, after });
    } else {
      changes.push({ code: "SECURITY_HEADER_MODIFIED", severity: isCrit ? "high" : "warning", requirement: "11.6.1", subject: k, summary: `Header '${k}' modified.`, before, after });
    }
  }

  const critical = changes.filter((c) => c.severity === "critical").length;
  const high = changes.filter((c) => c.severity === "high").length;
  const warning = changes.filter((c) => c.severity === "warning").length;
  const info = changes.filter((c) => c.severity === "info").length;

  let verdict = "PASS";
  if (critical > 0 || high > 0) verdict = "TAMPER_DETECTED";
  else if (warning > 0 || info > 0 || baseline.baselineFingerprint !== current.baselineFingerprint) verdict = "WARN";

  return {
    ok: true,
    verdict,
    exitCode: verdict === "TAMPER_DETECTED" ? 1 : 0,
    fingerprintMatch: baseline.baselineFingerprint === current.baselineFingerprint && changes.length === 0,
    counts: { totalChanges: changes.length, critical, high, warning, info },
    changes,
    checkedAt: new Date().toISOString(),
  };
}

function csvCell(raw) {
  let s = String(raw ?? "").replace(/\r?\n/g, " ");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function buildCsv(snapshot) {
  const header = ["Script ID", "Kind", "Scope", "Category", "Vendor", "Source URL", "Authorization Status", "Business Justification (Req 6.4.3)", "SRI Status", "SHA-384", "SHA-256", "Captured UTC"];
  const rows = [header.map(csvCell).join(",")];
  for (const s of snapshot.scripts) {
    rows.push([s.id, s.kind, s.executionScope, s.category, s.vendor ?? "Unknown", s.src ?? "(inline)", s.authorizationStatus, s.businessJustification, s.sriStatus, s.sha384 ?? "", s.sha256 ?? "", snapshot.capturedAt].map(csvCell).join(","));
  }
  return `${rows.join("\r\n")}\r\n`;
}

function parseArgs(argv) {
  const cmd = argv[0];
  const flags = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    }
  }
  return { cmd, flags };
}

function shouldFail(diff, failOn) {
  const level = String(failOn || "high").toLowerCase();
  if (level === "critical") return diff.counts.critical > 0;
  if (level === "warn" || level === "warning") return diff.counts.critical > 0 || diff.counts.high > 0 || diff.counts.warning > 0;
  return diff.counts.critical > 0 || diff.counts.high > 0;
}

function writeTextFile(filePath, content) {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

async function main() {
  const { cmd, flags } = parseArgs(process.argv.slice(2));
  if (cmd === "--version" || cmd === "-V" || flags.version) {
    console.log(`pci643 ${VERSION}`);
    process.exit(0);
  }
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    console.log(`pci643 v${VERSION} — PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 Script & Header Integrity CLI
Usage:
  pci643 scan  --url <url> [--out baseline.json] [--csv inventory.csv] [--sarif [results.sarif]] [--no-probe] [--allow-localhost]
  pci643 init  --url <url> --out baseline.json [--csv inventory.csv] [--sarif [results.sarif]] [--allow-localhost]
  pci643 check --url <url> --baseline baseline.json [--fail-on critical|high|warn] [--sarif [results.sarif]] [--webhook <url>] [--json] [--allow-localhost]
  pci643 diff  --baseline a.json --current b.json [--fail-on critical|high|warn] [--sarif [results.sarif]] [--json]`);
    process.exit(0);
  }

  const allowLocalhost = Boolean(flags["allow-localhost"]);
  const probeExternal = !Boolean(flags["no-probe"]);
  const sarifOutPath = flags.sarif === true ? "pci643.sarif" : (typeof flags.sarif === "string" && flags.sarif.trim() ? flags.sarif.trim() : "");

  try {
    if (cmd === "scan" || cmd === "init") {
      if (!flags.url) throw new Error("Missing required --url <url>");
      const snap = await scanUrl(String(flags.url), { probeExternal, allowLocalhost });
      if (flags.out) {
        writeTextFile(String(flags.out), `${JSON.stringify(snap, null, 2)}\n`);
      }
      if (flags.csv) {
        writeTextFile(String(flags.csv), buildCsv(snap));
      }
      if (sarifOutPath) {
        const sarif = buildSarifFromScan(snap, { artifactPath: flags.out ? String(flags.out) : "pci643-baseline.json" });
        writeTextFile(sarifOutPath, `${JSON.stringify(sarif, null, 2)}\n`);
      }
      if (flags.json || !flags.out) {
        console.log(JSON.stringify(snap, null, 2));
      } else {
        console.log(`[pci643] Captured baseline for ${snap.finalUrl}`);
        console.log(`  Scripts: ${snap.scripts.filter((s) => s.executionScope === "executable").length} executable`);
        console.log(`  Baseline Fingerprint: ${snap.baselineFingerprint}`);
        console.log(`  Saved to: ${flags.out}`);
        if (sarifOutPath) console.log(`  SARIF 2.1.0 written to: ${sarifOutPath}`);
      }
      process.exit(0);
    }

    if (cmd === "check" || cmd === "diff") {
      if (!flags.baseline) throw new Error("Missing required --baseline <file.json>");
      const baseline = JSON.parse(fs.readFileSync(String(flags.baseline), "utf8"));
      let current;
      if (cmd === "diff") {
        if (!flags.current) throw new Error("Missing required --current <file.json>");
        current = JSON.parse(fs.readFileSync(String(flags.current), "utf8"));
      } else {
        if (!flags.url) throw new Error("Missing required --url <url>");
        current = await scanUrl(String(flags.url), { probeExternal, allowLocalhost });
      }

      const diff = diffSnapshots(baseline, current);
      const failed = shouldFail(diff, flags["fail-on"]);
      diff.exitCode = failed ? 1 : 0;

      if (sarifOutPath) {
        const sarif = buildSarifFromDiff(diff, {
          targetUrl: current.finalUrl || current.targetUrl || baseline.finalUrl || baseline.targetUrl,
          artifactPath: String(flags.baseline),
          baselineFingerprint: current.baselineFingerprint || "",
        });
        writeTextFile(sarifOutPath, `${JSON.stringify(sarif, null, 2)}\n`);
      }

      if (flags.webhook && failed) {
        try {
          await assertSafeUrl(String(flags.webhook), allowLocalhost);
          await fetch(String(flags.webhook), {
            method: "POST",
            headers: { "Content-Type": "application/json", "User-Agent": USER_AGENT },
            body: JSON.stringify({
              text: `[PCI643 ALERT] ${diff.verdict} on ${current.finalUrl || current.targetUrl}: ${diff.counts.critical} critical, ${diff.counts.high} high changes detected.`,
              verdict: diff.verdict,
              targetUrl: current.finalUrl || current.targetUrl,
              baselineFingerprint: baseline.baselineFingerprint,
              currentFingerprint: current.baselineFingerprint,
              changes: diff.changes,
            }),
          });
        } catch (whErr) {
          console.error(`[pci643] Webhook delivery warning: ${whErr instanceof Error ? whErr.message : String(whErr)}`);
        }
      }

      if (flags.json) {
        console.log(JSON.stringify(diff, null, 2));
      } else {
        console.log(`[pci643] Verdict: ${diff.verdict} (exit ${diff.exitCode}) | Changes: ${diff.counts.totalChanges} (${diff.counts.critical} critical, ${diff.counts.high} high)`);
        for (const c of diff.changes) {
          console.log(`  - [${c.severity.toUpperCase()}][Req ${c.requirement}] ${c.code}: ${c.subject} — ${c.summary}`);
        }
        if (sarifOutPath) {
          console.log(`[pci643] SARIF 2.1.0 report written to: ${sarifOutPath}`);
        }
      }

      // GitHub Actions step outputs & rich Markdown summary when running inside Actions
      if (process.env.GITHUB_OUTPUT) {
        const outLines = [
          `verdict=${diff.verdict}`,
          `exit-code=${diff.exitCode}`,
          `changes-count=${diff.counts.totalChanges}`,
          `baseline-fingerprint=${current.baselineFingerprint}`,
          `sarif-file=${sarifOutPath}`,
        ];
        fs.appendFileSync(process.env.GITHUB_OUTPUT, `${outLines.join("\n")}\n`);
      }
      if (process.env.GITHUB_STEP_SUMMARY) {
        fs.appendFileSync(
          process.env.GITHUB_STEP_SUMMARY,
          buildGitHubStepSummary(diff, current, { sarifPath: sarifOutPath })
        );
      }

      process.exit(diff.exitCode);
    }

    throw new Error(`Unknown command: ${cmd}`);
  } catch (err) {
    console.error(`[pci643] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
