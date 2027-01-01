# PCI-DSS v4.0.1 Req 6.4.3, Req 11.6.1 & PCI SSC FAQ 1588 (SAQ A) Engineering Guide

Practical engineering and QSA-evidence reference for payment-page script authorization (**Requirement 6.4.3**), security-impacting HTTP header & script tamper detection (**Requirement 11.6.1**), **PCI SSC FAQ 1588 / SAQ A Rev 1** scope rules, and automated **SARIF 2.1.0 GitHub Code Scanning** remediation.

> **Interactive Edge Scanner, Live SVG Badges & 5-Folder QSA Audit Binder:** [https://pci643.cuhuuhoang.com/](https://pci643.cuhuuhoang.com/) · **Open-Source CLI:** `pip install pci643` / `everlasting-data-labs/pci643-guard@v1`

---

## 1. Requirement 6.4.3 vs. Requirement 11.6.1 (Mandatory Since March 31, 2025)

Both requirements became **mandatory** under PCI-DSS v4.0.1 on **March 31, 2025** and are actively tested during 2026–2027 QSA assessments and SAQ A-EP / SAQ A annual attestations:

| Requirement | Core Mandate | Required Assessor Evidence | Automated Check in `pci643-guard` |
| :--- | :--- | :--- | :--- |
| **Req 6.4.3** | Every payment-page script loaded and executed in the consumer's browser must be **explicitly authorized**, verified for **cryptographic integrity**, and tracked in an **inventory with written business/technical justification**. | Complete external + inline script inventory (CSV/Markdown), SHA-384/SHA-256 hashes or SRI attributes, PSP vs. tracker review, owner & change-ticket justification. | `pci643 init --csv inventory.csv` + `PCI-DSS-6.4.3-*` SARIF rules |
| **Req 11.6.1** | Deploy a **change- and tamper-detection mechanism** to alert personnel to unauthorized modifications of security-impacting HTTP headers and payment-page script contents **at least once every 7 days** (or per Req 12.3.1 TRA; hourly recommended). | Deterministic cryptographic baseline (`pci643-baseline/v1`), tamper-evident monitoring ledger, webhook/Security tab alerts, and incident response runbook. | `pci643 check --baseline ... --sarif` + hourly GitHub Action or Pro Cloud Cron |

---

## 2. PCI SSC FAQ 1588 & SAQ A Rev 1 — Does Req 6.4.3 / 11.6.1 Still Apply to SAQ A?

In early 2025, the PCI Security Standards Council issued **SAQ A Revision 1** and **FAQ 1588**, clarifying scope for e-commerce merchants whose payment pages embed a **PCI-validated TPSP/PSP hosted iframe** (Stripe Elements, Adyen Drop-in, Braintree Hosted Fields, PayPal Smart Buttons, Polar.sh, Paddle):

1. **Hosted-Redirect Merchants (Full Redirect Off-Site):** If the customer leaves your domain completely to a PSP-hosted checkout URL (no payment iframe embedded on your site), Req 6.4.3 and 11.6.1 sit with the PSP.
2. **Embedded-Iframe SAQ A Merchants (Parent Page Under Your Domain):** While SAQ A Rev 1 removed explicit Req 6.4.3/11.6.1 checkboxes for qualifying SAQ A merchants, **SAQ A Eligibility Criteria & FAQ 1588 explicitly require** the merchant to confirm that the parent web page hosting the payment iframe is **protected against script attacks (e-skimming / Magecart iframe swaps)** — either via technical controls provided by the TPSP or merchant-side controls (CSP + script/header integrity monitoring).
3. **Why QSAs & Acquirers Still Ask for Script Integrity Proof:** A compromised parent checkout page can swap a legitimate Stripe/Adyen iframe for an attacker-controlled card form in 3 lines of injected JS without touching the PSP iframe itself. Running hourly `pci643-guard` checks + keeping a **5-Folder QSA Audit Binder** (including `SAQ-A-Rev1-FAQ-1588-Attestation.md` and `Req-12.3.1-Targeted-Risk-Analysis.md`) closes this audit question cleanly in minutes.

---

## 3. Handling Dynamic PSP SDKs (Stripe, Adyen, Braintree, PayPal) Without Static SRI

A common audit blocker: major PSPs (`js.stripe.com/v3/`, `checkoutshopper-live.adyen.com`, `js.braintreegateway.com`, `www.paypal.com/sdk/js`) intentionally serve **dynamically updated bundles** and explicitly advise **against** pinning a static HTML `integrity="sha384-..."` attribute (which breaks checkout on routine PSP security updates).

**QSA-Accepted Compensating Control Pattern (`dynamic-psp-exempt`):**
- Pin the exact PSP script origin in your `Content-Security-Policy` (`script-src 'self' https://js.stripe.com` — never `script-src *` or `'unsafe-inline'`).
- Continuously monitor the live page HTML, script tags, and HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Reporting-Endpoints`) with `pci643-guard` at least hourly (exceeding the 7-day Req 11.6.1 floor).
- Document the PSP's current **Attestation of Compliance (AOC)** and explicit business justification in your Req 6.4.3 script inventory (`pci643-guard` auto-classifies Stripe, Adyen, Braintree, PayPal, Polar.sh, Creem.io, Square, Paddle, and Checkout.com!).
- Enforce strict **SHA-384 SRI + `crossorigin="anonymous"`** on all static third-party CDN scripts (`cdnjs`, `jsdelivr`, `unpkg`), and **remove analytics/tag-manager scripts** (GTM, Meta Pixel, Hotjar, FullStory) from payment routes wherever possible.

---

## 4. SARIF 2.1.0 Rule Catalog & Exact CLI Remediation

When `pci643-guard` runs in GitHub Actions with `upload-sarif: "true"`, every finding surfaces natively under **GitHub Security → Code Scanning Alerts**:

| SARIF 2.1.0 Rule ID | Default Level | Req | Cause & Recommended Fix |
| :--- | :---: | :---: | :--- |
| `PCI-DSS-6.4.3-UNAUTHORIZED-SCRIPT-ADDED` | `error` | `6.4.3` | New `<script>` not in `pci643-baseline.json`. **Fix:** Investigate immediately for Magecart/GTM injection; remove unauthorized script or obtain change-ticket approval and re-run `pci643 init`. |
| `PCI-DSS-11.6.1-SCRIPT-HASH-MODIFIED` | `error` | `11.6.1` | SHA-384/SHA-256 hash of an authorized script mutated. **Fix:** Compare deployed commit against `before`/`after` hashes in SARIF/JSON; trigger incident runbook if unexplained. |
| `PCI-DSS-6.4.3-SCRIPT-SRI-CHANGED` | `error` | `6.4.3` | `integrity="..."` attribute modified or stripped from `<script>`. **Fix:** Restore valid SHA-384 SRI attribute. |
| `PCI-DSS-6.4.3-SRI-MISMATCH` | `error` | `6.4.3` | Live script bytes do not match declared `integrity` hash. **Fix:** Verify CDN/origin integrity and recompute SHA-384 hash. |
| `PCI-DSS-6.4.3-MISSING-SRI` | `warning` | `6.4.3` | Static third-party script lacks `integrity="sha384-..."`. **Fix:** Add SRI + `crossorigin="anonymous"` or self-host the script under `'self'`. |
| `PCI-DSS-6.4.3-UNVERIFIED-SCRIPT` | `error`/`warning` | `6.4.3` | Analytics tracker (GTM/GA/Hotjar/Pixel) or unrecognized third-party domain on payment route. **Fix:** Remove from checkout page or document written Req 6.4.3 justification. |
| `PCI-DSS-11.6.1-SECURITY-HEADER-REMOVED` | `error` | `11.6.1` | Critical header (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`) stripped. **Fix:** Restore edge/CDN header policy immediately. |
| `PCI-DSS-11.6.1-SECURITY-HEADER-MODIFIED` | `warning` | `11.6.1` | Monitored security header value drifted from baseline. **Fix:** Verify change ticket and re-baseline via `pci643 init`. |
| `PCI-DSS-11.6.1-MISSING-SECURITY-HEADER` | `warning` | `11.6.1` | Payment page lacks a critical security header on initial scan. **Fix:** Configure strict CSP, HSTS, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`. |

---

## 5. End-to-End CI/CD & CLI Workflow

```bash
# 1. Capture authorized baseline + QSA script inventory CSV + SARIF 2.1.0 scan
pip install pci643
pci643 init \
  --url https://checkout.yourdomain.com/pay \
  --out .pci643/checkout-baseline.json \
  --csv .pci643/script-inventory.csv \
  --sarif pci643-init.sarif

# 2. Verify live payment page against approved baseline (exits 1 on tamper!)
pci643 check \
  --url https://checkout.yourdomain.com/pay \
  --baseline .pci643/checkout-baseline.json \
  --fail-on high \
  --sarif pci643-results.sarif

# 3. Offline baseline-to-baseline diff during release promotion
pci643 diff \
  --baseline .pci643/checkout-baseline.json \
  --current .pci643/staging-snapshot.json \
  --fail-on high \
  --sarif pci643-diff.sarif
```

### Live GitHub Actions Hourly Schedule (Exceeds Req 11.6.1 7-Day Floor)

```yaml
- name: Verify payment-page scripts & headers (PCI-DSS 6.4.3 & 11.6.1)
  uses: everlasting-data-labs/pci643-guard@v1
  with:
    url: "https://checkout.yourdomain.com/pay"
    baseline: ".pci643/checkout-baseline.json"
    fail-on: "high"
    sarif-file: "pci643-results.sarif"
    upload-sarif: "true"
```

---

## 6. Live SVG Trust Badge & 5-Folder QSA Audit Binder

Display a live, SSRF-hardened compliance grade badge in your repository or security portal:

```markdown
[![PCI 6.4.3](https://pci643.cuhuuhoang.com/api/badge.svg?url=https%3A%2F%2Fcheckout.yourdomain.com%2Fpay)](https://pci643.cuhuuhoang.com/?url=https%3A%2F%2Fcheckout.yourdomain.com%2Fpay)
```

Need complete assessor-ready deliverables without assembling spreadsheets by hand? **[PCI643 Guard Studio](https://pci643.cuhuuhoang.com/)** packages a **5-Folder QSA Audit Binder (`.zip` with 10 files + `SHA256SUMS.txt`)** covering `SAQ-A-Rev1-FAQ-1588-Attestation.md`, `Req-12.3.1-Targeted-Risk-Analysis.md`, formula-safe script inventories, header baselines, SHA-256 hash-chained monitoring ledgers, and tamper SOPs:

- **Free Edge Scanner & Binder Preview:** [https://pci643.cuhuuhoang.com/](https://pci643.cuhuuhoang.com/)
- **`$59` One-Time Self-Hosted QSA Evidence Pack** · **`$149` Multi-Client Agency QSA Pack** (white-label `organizationLabel`, 25 activations) · **`$19/mo` Pro Cloud Edge Cron Monitor** ([Pricing](https://pci643.cuhuuhoang.com/pricing.html)).
