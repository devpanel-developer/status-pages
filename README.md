# status-pages

Zero-cost website uptime & SSL monitoring powered by **GitHub Actions** and **GitHub Pages**.

**Live status page:** https://devpanel-developer.github.io/status-pages/

## How it works

1. `sites.yml` lists the public websites to monitor.
2. A GitHub Actions workflow (`.github/workflows/monitor.yml`) runs about every **10 minutes** (GitHub cron can drift a few minutes under load) and can also be started manually from the **Actions** tab.
3. The workflow runs `scripts/check_and_build.py` (Python 3 + PyYAML, no AI/LLM, zero LLM tokens). For each enabled site it records:
   - HTTP status code and whether it matches `expected_status`
   - response time in ms (sites slower than `latency_warn_ms` are shown as **SLOW**)
   - optional `expected_text` that must appear in the page body
   - TLS/SSL certificate expiry date and days remaining
4. Results are appended to `data/status.json` (latest snapshot) and `data/history/<slug>.json` (rolling last 288 checks, about 48h, plus daily uptime stats for up to 90 days). 24h and overall uptime % are computed from these.
5. Static pages are generated into `docs/`:
   - `docs/index.html` — overview dashboard with an overall banner (All Systems Operational / Degraded Performance / Partial or Major Outage), sites grouped into **Internal** and **Customers**, status badge, uptime, response time, SSL days left and a mini history bar.
   - `docs/sites/<slug>/index.html` — one dedicated page per site with current status, latency, SSL expiry, uptime bar, recent check log and daily uptime.
6. The workflow commits changed `data/` and `docs/` back to `main` as `github-actions[bot]`, and GitHub Pages serves `docs/` from `main`.

## Add or remove a site

Edit `sites.yml` and commit to `main`:

```yaml
  - slug: example-customer      # unique, lowercase, URL-safe; becomes /sites/example-customer/
    name: Example Customer Site
    group: customer             # "internal" or "customer"
    url: https://www.example.com
    expected_status: 200
    # expected_text: "Welcome"  # optional
    enabled: true               # set false to pause without deleting
```

Defaults (`timeout_seconds: 10`, `expected_status: 200`, `ssl_warn_days: 14`, `latency_warn_ms: 3000`) can be overridden per site.

## Slack alerts (optional, later)

Alerts fire only on state changes: UP -> DOWN, DOWN -> UP (recovered), and when SSL days left newly drop to `ssl_warn_days` or below.

To enable them:

1. Create a Slack incoming webhook for the channel you want.
2. In this repo go to **Settings > Secrets and variables > Actions > New repository secret**.
3. Name: `SLACK_WEBHOOK_URL`, value: the webhook URL.

If the secret is not set, Slack alerting is silently skipped and monitoring continues normally. **Never** put the webhook URL in any file in this repo.

## Security rules

- This repository is **public**. Never commit secrets, tokens, webhook URLs, credentials, or private/internal-only URLs.
- Only list publicly reachable URLs in `sites.yml`.
- Alert webhooks belong only in **GitHub Actions encrypted Secrets**.

## Run locally

```bash
pip install pyyaml
python3 scripts/check_and_build.py
# open docs/index.html
```
