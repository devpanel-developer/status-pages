#!/usr/bin/env python3
"""Zero-LLM-token uptime & SSL checker + static status page generator.

Reads sites.yml, checks every enabled site concurrently (HTTP status, latency,
optional expected text, TLS certificate expiry), updates data/status.json and
data/history/<slug>.json, optionally posts Slack alerts on state changes (only
if SLACK_WEBHOOK_URL is set), and writes static pages into docs/.

Dependencies: Python 3.9+ standard library and PyYAML.
"""
from __future__ import annotations

import html
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SITES_FILE = ROOT / "sites.yml"
DATA_DIR = ROOT / "data"
HISTORY_DIR = DATA_DIR / "history"
STATUS_FILE = DATA_DIR / "status.json"
DOCS_DIR = ROOT / "docs"

MAX_CHECKS = 288          # ~48h at 10-minute intervals
MAX_DAILY_DAYS = 90       # keep 90 days of daily stats
USER_AGENT = "status-pages-monitor/1.0 (+https://github.com/devpanel-developer/status-pages)"
UTC7 = timezone(timedelta(hours=7))


# ---------------------------------------------------------------- helpers
def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def fmt_times(s: str | None) -> str:
    if not s:
        return "never"
    dt = parse_iso(s)
    return f"{dt.strftime('%Y-%m-%d %H:%M')} UTC / {dt.astimezone(UTC7).strftime('%H:%M')} (UTC+7)"


def load_json(path: Path, default):
    try:
        with path.open() as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def dump_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def write_if_changed(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def esc(v) -> str:
    return html.escape(str(v), quote=True)


# ---------------------------------------------------------------- checks
class _NoRedirectLimit(urllib.request.HTTPRedirectHandler):
    pass


def check_http(url: str, timeout: float, expected_status: int, expected_text: str | None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    start = time.monotonic()
    status = None
    body = b""
    error = None
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read(2_000_000)
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body = e.read(2_000_000)
        except Exception:
            body = b""
    except (urllib.error.URLError, socket.timeout, ssl.SSLError, ConnectionError, OSError) as e:
        error = f"{type(e).__name__}: {getattr(e, 'reason', e)}"
    except Exception as e:  # never crash the whole run because of one site
        error = f"{type(e).__name__}: {e}"
    latency_ms = int(round((time.monotonic() - start) * 1000))

    if error:
        return False, status, latency_ms, error
    if status != expected_status:
        return False, status, latency_ms, f"expected HTTP {expected_status}, got {status}"
    if expected_text:
        text = body.decode("utf-8", errors="replace")
        if expected_text not in text:
            return False, status, latency_ms, f"expected text not found: {expected_text!r}"
    return True, status, latency_ms, None


def check_ssl(url: str, timeout: float):
    m = re.match(r"^https://([^/:]+)(?::(\d+))?", url.strip(), re.I)
    if not m:
        return None, None, None
    host, port = m.group(1), int(m.group(2) or 443)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        exp = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        days = int((exp - datetime.now(timezone.utc)).total_seconds() // 86400)
        return iso(exp), days, None
    except Exception as e:
        return None, None, f"{type(e).__name__}: {getattr(e, 'reason', e)}"


def check_site(site: dict) -> dict:
    url = site["url"]
    timeout = float(site["timeout_seconds"])
    ok, status, latency, err = check_http(url, timeout, int(site["expected_status"]), site.get("expected_text"))
    ssl_exp, ssl_days, ssl_err = check_ssl(url, timeout)
    return {
        "slug": site["slug"],
        "ok": ok,
        "status_code": status,
        "latency_ms": latency,
        "error": err,
        "ssl_expires_at": ssl_exp,
        "ssl_days_left": ssl_days,
        "ssl_error": ssl_err,
    }


# ---------------------------------------------------------------- history
def update_history(hist: dict, res: dict, ts: str) -> dict:
    checks = hist.get("checks", [])
    checks.append({
        "t": ts,
        "ok": res["ok"],
        "code": res["status_code"],
        "ms": res["latency_ms"],
        "ssl_days": res["ssl_days_left"],
        **({"err": res["error"]} if res["error"] else {}),
    })
    hist["checks"] = checks[-MAX_CHECKS:]

    day = ts[:10]
    daily = hist.get("daily", {})
    d = daily.get(day, {"total": 0, "up": 0})
    d["total"] += 1
    d["up"] += 1 if res["ok"] else 0
    daily[day] = d
    for k in sorted(daily)[:-MAX_DAILY_DAYS]:
        del daily[k]
    hist["daily"] = daily
    return hist


def pct(up: int, total: int):
    return round(100.0 * up / total, 2) if total else None


def uptime_stats(hist: dict, now: datetime):
    checks = hist.get("checks", [])
    cutoff_24 = now - timedelta(hours=24)
    last24 = [c for c in checks if parse_iso(c["t"]) >= cutoff_24]
    u24 = pct(sum(1 for c in last24 if c["ok"]), len(last24))
    daily = hist.get("daily", {})
    tot = sum(d["total"] for d in daily.values())
    up = sum(d["up"] for d in daily.values())
    return u24, pct(up, tot), len(daily)


# ---------------------------------------------------------------- slack
def send_slack(messages: list[str]) -> None:
    webhook = (os.environ.get("SLACK_WEBHOOK_URL") or "").strip()
    if not webhook or not messages:
        return
    payload = json.dumps({"text": "\n".join(messages)}).encode()
    req = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"Slack alert sent ({resp.status}).")
    except Exception as e:
        # Never fail the monitoring run because Slack is unreachable.
        print(f"Slack alert failed: {type(e).__name__}", file=sys.stderr)


# ---------------------------------------------------------------- rendering
CSS = """
:root{--bg:#0f172a;--card:#1e293b;--muted:#94a3b8;--text:#e2e8f0;--up:#22c55e;--down:#ef4444;--warn:#f59e0b;--slow:#eab308;--line:#334155}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
a{color:#93c5fd;text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px 48px}
header h1{margin:0 0 4px;font-size:1.6rem}.sub{color:var(--muted);font-size:.9rem}
.banner{margin:20px 0;padding:16px 20px;border-radius:12px;font-size:1.15rem;font-weight:600;display:flex;align-items:center;gap:10px}
.banner.up{background:rgba(34,197,94,.15);border:1px solid var(--up)}.banner.warn{background:rgba(245,158,11,.15);border:1px solid var(--warn)}.banner.down{background:rgba(239,68,68,.15);border:1px solid var(--down)}
h2.group{font-size:1.1rem;margin:28px 0 12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.card h3{margin:0;font-size:1.1rem}.card .url{font-size:.8rem;color:var(--muted);word-break:break-all}
.row{display:flex;justify-content:space-between;align-items:center;gap:8px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.78rem;font-weight:700;letter-spacing:.04em}
.badge.up{background:var(--up);color:#052e16}.badge.down{background:var(--down);color:#fff}.badge.deg{background:var(--slow);color:#422006}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin:14px 0 10px}
.stat .k{font-size:.72rem;color:var(--muted);text-transform:uppercase}.stat .v{font-size:1.05rem;font-weight:600}
.bars{display:flex;gap:2px;height:26px;align-items:stretch;margin:8px 0 4px}
.bars span{flex:1;border-radius:2px;min-width:2px;background:var(--line)}
.bars span.up{background:var(--up)}.bars span.down{background:var(--down)}
.legend{display:flex;justify-content:space-between;font-size:.72rem;color:var(--muted)}
.warn-text{color:var(--warn);font-weight:600}.err{color:#fca5a5;font-size:.85rem;margin-top:6px}
table{width:100%;border-collapse:collapse;font-size:.88rem;background:var(--card);border-radius:12px;overflow:hidden}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:600;font-size:.78rem;text-transform:uppercase}
td.up{color:var(--up);font-weight:600}td.down{color:var(--down);font-weight:600}
footer{margin-top:40px;color:var(--muted);font-size:.8rem;text-align:center}
.back{display:inline-block;margin-bottom:12px}
"""


def page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="300">
<title>{esc(title)}</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
{body}
<footer>Generated by GitHub Actions (scripts only, no AI). Checks run about every 10 minutes. <a href="https://github.com/devpanel-developer/status-pages">Source</a></footer>
</div>
</body>
</html>
"""


def site_state(s: dict) -> str:
    if not s["ok"]:
        return "down"
    if s.get("degraded"):
        return "degraded"
    return "up"


def badge(s: dict) -> str:
    st = site_state(s)
    if st == "up":
        return '<span class="badge up">UP</span>'
    if st == "degraded":
        return '<span class="badge deg">SLOW</span>'
    return '<span class="badge down">DOWN</span>'


def fmt_pct(v) -> str:
    return "n/a" if v is None else f"{v:.2f}%"


def ssl_html(s: dict) -> str:
    days = s.get("ssl_days_left")
    if days is None:
        return "n/a" if not s.get("ssl_error") else '<span class="warn-text">error</span>'
    cls = ' class="warn-text"' if days <= s.get("ssl_warn_days", 14) else ""
    return f"<span{cls}>{days} days</span>"


def bars_html(checks: list, n: int = 60) -> str:
    recent = checks[-n:]
    pad = n - len(recent)
    parts = ["<span></span>"] * pad
    for c in recent:
        label = f"{fmt_times(c['t'])} - {'UP' if c['ok'] else 'DOWN'} - {c.get('ms')} ms"
        parts.append(f'<span class="{"up" if c["ok"] else "down"}" title="{esc(label)}"></span>')
    return '<div class="bars">' + "".join(parts) + "</div>"


def card(s: dict, hist: dict) -> str:
    link = f"sites/{esc(s['slug'])}/"
    return f"""<div class="card">
  <div class="row"><h3><a href="{link}">{esc(s['name'])}</a></h3>{badge(s)}</div>
  <div class="url"><a href="{esc(s['url'])}" rel="noopener">{esc(s['url'])}</a></div>
  <div class="stats">
    <div class="stat"><div class="k">Uptime 24h</div><div class="v">{fmt_pct(s.get('uptime_24h'))}</div></div>
    <div class="stat"><div class="k">Response</div><div class="v">{s['latency_ms']} ms</div></div>
    <div class="stat"><div class="k">SSL left</div><div class="v">{ssl_html(s)}</div></div>
  </div>
  {bars_html(hist.get('checks', []))}
  <div class="legend"><span>older</span><span>last {min(60, len(hist.get('checks', [])))} checks</span><span>newer</span></div>
  {f'<div class="err">{esc(s["error"])}</div>' if s.get("error") else ""}
  <div class="sub" style="margin-top:8px">Checked {esc(fmt_times(s.get('checked_at')))}</div>
</div>"""


def render_index(status: dict, histories: dict) -> str:
    sites = status["sites"]
    down = [s for s in sites if not s["ok"]]
    degraded = [s for s in sites if s["ok"] and s.get("degraded")]
    if not sites:
        cls, txt = "warn", "No sites configured"
    elif len(down) == len(sites):
        cls, txt = "down", "Major Outage"
    elif down:
        cls, txt = "down", f"Partial Outage: {len(down)} of {len(sites)} site(s) down"
    elif degraded:
        cls, txt = "warn", f"Degraded Performance: {len(degraded)} site(s) slow"
    else:
        cls, txt = "up", "All Systems Operational"
    icon = {"up": "&#10003;", "warn": "&#9888;", "down": "&#10007;"}[cls]

    groups = [("internal", "Internal"), ("customer", "Customers")]
    body = f"""<header><h1>Status</h1><div class="sub">Website uptime &amp; SSL monitoring &middot; Last run {esc(fmt_times(status.get('generated_at')))}</div></header>
<div class="banner {cls}">{icon} {esc(txt)}</div>"""
    known = set()
    for key, label in groups:
        known.add(key)
        members = [s for s in sites if s.get("group") == key]
        if not members:
            continue
        body += f'<h2 class="group">{label}</h2><div class="grid">' + "".join(card(s, histories.get(s["slug"], {})) for s in members) + "</div>"
    others = [s for s in sites if s.get("group") not in known]
    if others:
        body += '<h2 class="group">Other</h2><div class="grid">' + "".join(card(s, histories.get(s["slug"], {})) for s in others) + "</div>"
    return page("Status - Uptime & SSL", body)


def render_site(s: dict, hist: dict, generated_at: str) -> str:
    checks = hist.get("checks", [])
    rows = []
    for c in reversed(checks[-50:]):
        rows.append(
            f"<tr><td>{esc(fmt_times(c['t']))}</td><td class='{'up' if c['ok'] else 'down'}'>{'UP' if c['ok'] else 'DOWN'}</td>"
            f"<td>{esc(c.get('code') if c.get('code') is not None else '-')}</td><td>{esc(c.get('ms'))} ms</td>"
            f"<td>{esc(c['ssl_days']) if c.get('ssl_days') is not None else '-'}</td><td>{esc(c.get('err', ''))}</td></tr>"
        )
    exp = s.get("ssl_expires_at")
    exp_txt = fmt_times(exp) if exp else ("n/a" + (f" ({s['ssl_error']})" if s.get("ssl_error") else ""))
    daily = hist.get("daily", {})
    daily_rows = "".join(
        f"<tr><td>{esc(day)}</td><td>{d['total']}</td><td>{fmt_pct(pct(d['up'], d['total']))}</td></tr>"
        for day, d in sorted(daily.items(), reverse=True)[:30]
    )
    body = f"""<a class="back" href="../../">&larr; Back to overview</a>
<header><div class="row"><h1>{esc(s['name'])}</h1>{badge(s)}</div>
<div class="sub"><a href="{esc(s['url'])}" rel="noopener">{esc(s['url'])}</a> &middot; {esc(s.get('group', ''))} &middot; Last checked {esc(fmt_times(s.get('checked_at')))}</div></header>
<div class="card" style="margin-top:20px">
  <div class="stats" style="grid-template-columns:repeat(auto-fit,minmax(140px,1fr))">
    <div class="stat"><div class="k">HTTP status</div><div class="v">{esc(s.get('status_code') if s.get('status_code') is not None else 'no response')}</div></div>
    <div class="stat"><div class="k">Response time</div><div class="v">{s['latency_ms']} ms</div></div>
    <div class="stat"><div class="k">Uptime 24h</div><div class="v">{fmt_pct(s.get('uptime_24h'))}</div></div>
    <div class="stat"><div class="k">Uptime overall ({s.get('history_days', 0)} day(s))</div><div class="v">{fmt_pct(s.get('uptime_overall'))}</div></div>
    <div class="stat"><div class="k">SSL days left</div><div class="v">{ssl_html(s)}</div></div>
    <div class="stat"><div class="k">SSL expires</div><div class="v" style="font-size:.9rem">{esc(exp_txt)}</div></div>
  </div>
  {f'<div class="err">{esc(s["error"])}</div>' if s.get("error") else ""}
  {bars_html(checks, 90)}
  <div class="legend"><span>older</span><span>recent checks</span><span>newer</span></div>
</div>
<h2 class="group">Recent checks</h2>
<div style="overflow-x:auto"><table><thead><tr><th>Time</th><th>Result</th><th>HTTP</th><th>Latency</th><th>SSL days</th><th>Error</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<h2 class="group">Daily uptime</h2>
<div style="overflow-x:auto"><table><thead><tr><th>Day (UTC)</th><th>Checks</th><th>Uptime</th></tr></thead><tbody>{daily_rows}</tbody></table></div>"""
    return page(f"{s['name']} - Status", body)


# ---------------------------------------------------------------- main
def main() -> int:
    cfg = yaml.safe_load(SITES_FILE.read_text()) or {}
    defaults = cfg.get("defaults") or {}
    raw_sites = cfg.get("sites") or []

    sites = []
    seen = set()
    for s in raw_sites:
        if not s or not s.get("enabled", True):
            continue
        slug = str(s.get("slug", "")).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug):
            print(f"Skipping site with invalid slug: {slug!r}", file=sys.stderr)
            continue
        if slug in seen:
            print(f"Skipping duplicate slug: {slug}", file=sys.stderr)
            continue
        seen.add(slug)
        sites.append({
            "slug": slug,
            "name": s.get("name") or slug,
            "group": s.get("group", "internal"),
            "url": s["url"],
            "expected_status": s.get("expected_status", defaults.get("expected_status", 200)),
            "expected_text": s.get("expected_text"),
            "timeout_seconds": s.get("timeout_seconds", defaults.get("timeout_seconds", 10)),
            "ssl_warn_days": int(s.get("ssl_warn_days", defaults.get("ssl_warn_days", 14))),
            "latency_warn_ms": int(s.get("latency_warn_ms", defaults.get("latency_warn_ms", 3000))),
        })

    now = now_utc()
    ts = iso(now)
    prev_status = load_json(STATUS_FILE, {})
    prev_by_slug = {s["slug"]: s for s in prev_status.get("sites", [])}

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(sites)))) as ex:
        results = list(ex.map(check_site, sites))

    alerts: list[str] = []
    out_sites = []
    histories = {}
    for site, res in zip(sites, results):
        slug = site["slug"]
        hpath = HISTORY_DIR / f"{slug}.json"
        hist = load_json(hpath, {"slug": slug, "checks": [], "daily": {}})
        hist = update_history(hist, res, ts)
        dump_json(hpath, hist)
        histories[slug] = hist
        u24, uall, ndays = uptime_stats(hist, now)

        prev = prev_by_slug.get(slug, {})
        ssl_warn = res["ssl_days_left"] is not None and res["ssl_days_left"] <= site["ssl_warn_days"]
        prev_ssl_warn = bool(prev.get("ssl_warn", False))

        if prev:  # only alert on transitions, never on the very first run
            if prev.get("ok", True) and not res["ok"]:
                alerts.append(f":red_circle: *{site['name']}* is DOWN ({site['url']}): {res['error']}")
            elif not prev.get("ok", True) and res["ok"]:
                alerts.append(f":large_green_circle: *{site['name']}* has RECOVERED ({site['url']}), {res['latency_ms']} ms")
        if ssl_warn and not prev_ssl_warn:
            alerts.append(f":warning: *{site['name']}* SSL certificate expires in {res['ssl_days_left']} day(s) ({res['ssl_expires_at']})")

        out_sites.append({
            "slug": slug,
            "name": site["name"],
            "group": site["group"],
            "url": site["url"],
            "ok": res["ok"],
            "degraded": bool(res["ok"] and res["latency_ms"] > site["latency_warn_ms"]),
            "status_code": res["status_code"],
            "latency_ms": res["latency_ms"],
            "error": res["error"],
            "ssl_expires_at": res["ssl_expires_at"],
            "ssl_days_left": res["ssl_days_left"],
            "ssl_error": res["ssl_error"],
            "ssl_warn": ssl_warn,
            "ssl_warn_days": site["ssl_warn_days"],
            "uptime_24h": u24,
            "uptime_overall": uall,
            "history_days": ndays,
            "checked_at": ts,
        })
        print(f"{slug:24s} {'UP  ' if res['ok'] else 'DOWN'} code={res['status_code']} {res['latency_ms']}ms ssl_days={res['ssl_days_left']}"
              + (f" err={res['error']}" if res["error"] else ""))

    # Remove history files for sites no longer configured? Keep them (harmless); pages only list configured sites.

    status = {
        "generated_at": ts,
        "summary": {
            "total": len(out_sites),
            "up": sum(1 for s in out_sites if s["ok"]),
            "down": sum(1 for s in out_sites if not s["ok"]),
        },
        "sites": out_sites,
    }
    dump_json(STATUS_FILE, status)

    send_slack(alerts)
    for a in alerts:
        print("ALERT:", a)

    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    write_if_changed(DOCS_DIR / ".nojekyll", "")
    write_if_changed(DOCS_DIR / "index.html", render_index(status, histories))
    for s in out_sites:
        write_if_changed(DOCS_DIR / "sites" / s["slug"] / "index.html", render_site(s, histories.get(s["slug"], {}), ts))
    print(f"Done: {len(out_sites)} site(s) checked at {ts}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
