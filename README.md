# PCI643 Guard — Open-Source PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 CLI & GitHub Action

**GitHub Code Scanning Ready (SARIF 2.1.0)** · Zero-dependency payment-page `<script>` inventory (external + inline SHA-384/SHA-256 hashes, SRI verification, payment processor vs tracker classification) and HTTP security header baseline tamper detection (`pci643-baseline/v1`).

Live Edge Scanner, Live SVG Badges & 5-Folder QSA Audit Binder: **[https://pci643.cuhuuhoang.com](https://pci643.cuhuuhoang.com)**

## GitHub Code Scanning Ready (SARIF 2.1.0)

Native **SARIF 2.1.0** (`$schema`, `version: "2.1.0"`, `PCI-DSS-6.4.3-*` & `PCI-DSS-11.6.1-*` rules) pushes unauthorized script additions, script hash mutations, SRI tampering, and stripped CSP/HSTS headers directly into **GitHub Security -> Code Scanning Alerts** alongside rich `$GITHUB_STEP_SUMMARY` Markdown tables.

### Option A: One-Step GitHub Action with Built-In SARIF Upload

```yaml
name: PCI-DSS 6.4.3 & 11.6.1 Payment Page Guard
on:
  schedule:
    - cron: "0 * * * *" # Hourly Req 11.6.1 tamper detection (exceeds 7-day minimum)
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write # Required for GitHub Code Scanning SARIF upload

jobs:
  pci643-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Verify payment-page scripts & headers (SARIF 2.1.0)
        uses: everlasting-data-labs/pci643-guard@v1
        with:
          url: "https://checkout.yourdomain.com/pay"
          baseline: ".pci643/checkout-baseline.json"
          fail-on: "high"
          sarif-file: "pci643-results.sarif"
          upload-sarif: "true"
          webhook-url: ${{ secrets.PCI_ALERT_WEBHOOK_URL }}
```

### Option B: Explicit `github/codeql-action/upload-sarif@v3` Step

```yaml
- id: pci643
  continue-on-error: true
  uses: everlasting-data-labs/pci643-guard@v1
  with:
    url: "https://checkout.yourdomain.com/pay"
    baseline: ".pci643/checkout-baseline.json"
    sarif-file: "pci643-results.sarif"

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: ${{ steps.pci643.outputs.sarif-file }}
```

## Quickstart (Node.js >= 20, Zero Dependencies)

```bash
# 1. Capture authorized Req 6.4.3 & 11.6.1 baseline + QSA script inventory CSV + SARIF 2.1.0
node bin/pci643.mjs init \
  --url https://checkout.yourdomain.com/pay \
  --out .pci643/checkout-baseline.json \
  --csv .pci643/script-inventory.csv \
  --sarif pci643-scan.sarif

# 2. Verify live payment page against baseline (exits 1 on tamper + emits SARIF 2.1.0!)
node bin/pci643.mjs check \
  --url https://checkout.yourdomain.com/pay \
  --baseline .pci643/checkout-baseline.json \
  --fail-on high \
  --sarif pci643-results.sarif \
  --webhook "$SLACK_WEBHOOK_URL"
```

## Quickstart (Python 3.10+, Zero Dependencies)

```bash
# Install from PyPI
pip install pci643

# Capture authorized baseline + QSA CSV inventory + SARIF 2.1.0
pci643 init \
  --url https://checkout.yourdomain.com/pay \
  --out .pci643/checkout-baseline.json \
  --csv .pci643/script-inventory.csv \
  --sarif pci643-scan.sarif

# Verify live payment page against baseline (exits 1 on tamper + writes SARIF 2.1.0!)
pci643 check \
  --url https://checkout.yourdomain.com/pay \
  --baseline .pci643/checkout-baseline.json \
  --fail-on high \
  --sarif pci643-results.sarif
```

## Embed a Live PCI 6.4.3 Trust Badge in Your README

```markdown
[![PCI 6.4.3](https://pci643.cuhuuhoang.com/api/badge.svg?url=https%3A%2F%2Fcheckout.yourdomain.com%2Fpay)](https://pci643.cuhuuhoang.com/?url=https%3A%2F%2Fcheckout.yourdomain.com%2Fpay)
```

## SARIF 2.1.0 Rule IDs
- `PCI-DSS-6.4.3-UNAUTHORIZED-SCRIPT-ADDED` (`error`) — Unauthorized script injected onto payment page
- `PCI-DSS-11.6.1-SCRIPT-HASH-MODIFIED` (`error`) — Script SHA-384/SHA-256 hash mutated since baseline
- `PCI-DSS-6.4.3-SCRIPT-SRI-CHANGED` (`error`) — SRI integrity attribute modified or stripped
- `PCI-DSS-6.4.3-SRI-MISMATCH` (`error`) — Live script bytes do not match declared SRI hash
- `PCI-DSS-6.4.3-MISSING-SRI` (`warning`) — Static third-party script missing SHA-384 SRI
- `PCI-DSS-6.4.3-UNVERIFIED-SCRIPT` (`warning`/`error`) — Analytics tracker or unverified third-party script
- `PCI-DSS-11.6.1-SECURITY-HEADER-REMOVED` (`error`) — Security-impacting HTTP header removed
- `PCI-DSS-11.6.1-SECURITY-HEADER-MODIFIED` (`warning`/`error`) — Security-impacting HTTP header altered

## Documentation & Compliance Guides
- **[PCI-DSS v4.0.1 Req 6.4.3, Req 11.6.1 & PCI SSC FAQ 1588 (SAQ A) Engineering Guide](docs/pci-dss-6-4-3-saq-a-faq-1588-guide.md)** — SAQ A Rev 1 scope, dynamic PSP SDK compensating controls, full SARIF 2.1.0 remediation table, and QSA evidence packaging.
- **[PCI DSS 6.4.3 & 11.6.1 Tools Comparison: Out-of-CDE Zero-Agent vs. $25k/yr JS Suites](https://pci643.cuhuuhoang.com/guides/pci-6-4-3-tools-comparison-zero-agent.html)** — CDE scope & 3-year TCO comparison against Feroot, Reflectiz, Jscrambler, c/side, and Source Defense.
- **[PCI DSS 6.4.3 CSP & SHA-384 SRI Payment-Page Examples](https://pci643.cuhuuhoang.com/guides/pci-6-4-3-csp-sri-payment-page-examples.html)** — Copy-paste strict CSP, `Reporting-Endpoints`, and SRI headers for Stripe Elements, Adyen Drop-in, Braintree, PayPal, Nginx, and Next.js.
- **[Shopify, Stripe & Custom Checkout Script Inventory Guide](https://pci643.cuhuuhoang.com/guides/shopify-stripe-checkout-pci-6-4-3.html)** — Hosted redirect vs. iframe scope and GTM / Meta Pixel / Klaviyo / Intercom checkout remediation.

## License
MIT — Everlasting Data Labs / Everlasting Studio
