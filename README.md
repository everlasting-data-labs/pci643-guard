# PCI643 Guard — Open-Source PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 CLI & GitHub Action

Zero-dependency payment-page `<script>` inventory (external + inline SHA-384/SHA-256 hashes, SRI verification, payment processor vs tracker classification) and HTTP security header baseline tamper detection (`pci643-baseline/v1`).

Live Edge Scanner & QSA Evidence Pack Generator: **[https://pci643.cuhuuhoang.com](https://pci643.cuhuuhoang.com)**

## Quickstart (Node.js >= 20, Zero Dependencies)

```bash
# 1. Capture authorized Req 6.4.3 & 11.6.1 baseline + QSA script inventory CSV
node bin/pci643.mjs init \
  --url https://checkout.yourdomain.com/pay \
  --out .pci643/checkout-baseline.json \
  --csv .pci643/script-inventory.csv

# 2. Verify live payment page against baseline (exits 1 on tamper!)
node bin/pci643.mjs check \
  --url https://checkout.yourdomain.com/pay \
  --baseline .pci643/checkout-baseline.json \
  --fail-on high \
  --webhook "$SLACK_WEBHOOK_URL"
```

## Quickstart (Python 3.10+, Zero Dependencies)

```bash
# Install from PyPI
pip install pci643

# Capture authorized baseline + QSA CSV inventory
pci643 init \
  --url https://checkout.yourdomain.com/pay \
  --out .pci643/checkout-baseline.json \
  --csv .pci643/script-inventory.csv

# Verify live payment page against baseline (exits 1 on tamper!)
pci643 check \
  --url https://checkout.yourdomain.com/pay \
  --baseline .pci643/checkout-baseline.json \
  --fail-on high

# Or run directly from source without installing
PYTHONPATH=python python3 -m pci643 init --url https://checkout.yourdomain.com/pay --out baseline.json
PYTHONPATH=python python3 -m pci643 check --url https://checkout.yourdomain.com/pay --baseline baseline.json
```

## GitHub Action (Hourly Req 11.6.1 Cron + PR Gate)

```yaml
- uses: everlasting-data-labs/pci643-guard@v1
  with:
    url: "https://checkout.yourdomain.com/pay"
    baseline: ".pci643/checkout-baseline.json"
    fail-on: "high"
    webhook-url: ${{ secrets.PCI_ALERT_WEBHOOK_URL }}
```

## License
MIT — Everlasting Data Labs / Everlasting Studio
