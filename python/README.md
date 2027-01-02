# pci643 — PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 Script & Header Integrity CLI

**GitHub Code Scanning Ready (SARIF 2.1.0)** · Zero-dependency Python 3.10+ CLI for **PCI-DSS v4.0.1 Requirement 6.4.3** (payment-page `<script>` inventory, SHA-384/SHA-256 hashing, and SRI verification) and **Requirement 11.6.1** (HTTP security header audit and tamper detection).

Produces byte-for-byte identical `pci643-baseline/v1` SHA-256 fingerprints and matching **SARIF 2.1.0** rule IDs (`PCI-DSS-6.4.3-*` / `PCI-DSS-11.6.1-*`) to the Node.js CLI, GitHub Action (`everlasting-data-labs/pci643-guard@v1`), and the hosted Edge Scanner.

- **Live Edge Scanner, SVG Badges & 5-Folder QSA Binder:** https://pci643.cuhuuhoang.com
- **Documentation:** https://pci643.cuhuuhoang.com/docs.html
- **Zero-Agent vs. $25k/yr JS Suites Comparison:** https://pci643.cuhuuhoang.com/guides/pci-6-4-3-tools-comparison-zero-agent.html
- **Copy-Paste CSP & SHA-384 SRI Blueprints (Stripe, Adyen, PayPal):** https://pci643.cuhuuhoang.com/guides/pci-6-4-3-csp-sri-payment-page-examples.html
- **Source & GitHub Action:** https://github.com/everlasting-data-labs/pci643-guard

## Installation

```bash
pip install pci643
```

Requires Python 3.10+ and installs **zero third-party runtime dependencies** (Python standard library only).

## Usage

### 1. Capture an Authorized Baseline, QSA CSV & SARIF 2.1.0 Report

```bash
pci643 init \
  --url https://checkout.yourdomain.com/pay \
  --out .pci643/checkout-baseline.json \
  --csv .pci643/script-inventory.csv \
  --sarif pci643-scan.sarif
```

### 2. Verify a Live Payment Page Against Your Baseline (With SARIF 2.1.0)

Exits `0` on `PASS`, `1` on `TAMPER_DETECTED` (at or above `--fail-on`), and `2` on usage, network, or SSRF policy errors:

```bash
pci643 check \
  --url https://checkout.yourdomain.com/pay \
  --baseline .pci643/checkout-baseline.json \
  --fail-on high \
  --sarif pci643-results.sarif
```

Add `--json` for structured machine-readable output in CI/CD pipelines, or `--allow-localhost` when testing private staging runners.

### 3. Diff Two Captured Snapshots Offline

```bash
pci643 diff \
  --baseline .pci643/checkout-baseline.json \
  --current .pci643/current-snapshot.json \
  --fail-on high \
  --sarif pci643-diff.sarif \
  --json
```

### 4. Inspect a Page Without Saving a File

```bash
pci643 scan --url https://checkout.yourdomain.com/pay --sarif pci643-scan.sarif
```

## Security Controls

- **Built-in SSRF Guard:** Blocks `localhost`, RFC1918 private networks, cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), loopback/link-local IPv6, IPv4-mapped IPv6, and unsafe redirect hops by default (opt-in `--allow-localhost` for local CI staging).
- **CSV Formula Injection Neutralization:** Prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` cells when exporting QSA CSV inventories.
- **Zero External Dependencies:** Small auditable codebase suitable for locked-down compliance CI environments.

## GitHub Action (SARIF 2.1.0 Code Scanning Ready)

```yaml
- uses: everlasting-data-labs/pci643-guard@v1
  with:
    url: "https://checkout.yourdomain.com/pay"
    baseline: ".pci643/checkout-baseline.json"
    fail-on: "high"
    sarif-file: "pci643-results.sarif"
    upload-sarif: "true"
    webhook-url: ${{ secrets.PCI_ALERT_WEBHOOK_URL }}
```

## License

MIT — Everlasting Data Labs / Everlasting Studio
