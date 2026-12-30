"""Zero-dependency Python 3.10+ CLI for PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1.

Shares the exact canonical SHA-256 baseline fingerprint schema (`pci643-baseline/v1`)
with the Cloudflare Edge Scanner (https://pci643.cuhuuhoang.com) and Node.js CLI.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import __version__

USER_AGENT = f"PCI643-Guard-PyCLI/{__version__} (+https://pci643.cuhuuhoang.com)"

MONITORED_HEADER_KEYS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "x-content-type-options",
    "reporting-endpoints",
    "cross-origin-opener-policy",
)

CRITICAL_SECURITY_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
}

NON_EXECUTABLE_TYPES = {
    "application/ld+json",
    "application/json",
    "importmap",
    "speculationrules",
    "text/template",
    "text/html",
    "text/x-template",
    "text/plain",
    "application/octet-stream",
}

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

SCRIPT_RE = re.compile(r"<script\b([^>]*)>([\s\S]*?)</script\s*>", re.IGNORECASE)
COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
CSV_FORMULA_RE = re.compile(r"^[=+\-@\t\r]")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: bytes | str) -> str:
    b = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(b).hexdigest()


def _compute_hashes(data: bytes) -> dict[str, str]:
    d256 = hashlib.sha256(data).digest()
    d384 = hashlib.sha384(data).digest()
    return {
        "sha256": f"sha256-{base64.b64encode(d256).decode('ascii')}",
        "sha384": f"sha384-{base64.b64encode(d384).decode('ascii')}",
        "sha256Hex": d256.hex(),
    }


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return True
    return False


def _assert_safe_url(raw_url: str, allow_localhost: bool = False) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Blocked unsupported protocol: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise ValueError("Blocked URL with embedded credentials.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("Missing hostname.")
    if allow_localhost:
        return parsed
    if host in ("localhost", "metadata.google.internal") or host.endswith(
        (".local", ".internal", ".localhost", ".nip.io", ".sslip.io")
    ):
        raise ValueError(f"Blocked internal host: {host} (use --allow-localhost for staging)")
    try:
        ipaddress.ip_address(host)
        if _is_blocked_ip(host):
            raise ValueError(f"Blocked private/non-global IP: {host}")
        return parsed
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = info[4][0]
            if _is_blocked_ip(ip):
                raise ValueError(f"Host {host} resolved to non-global IP {ip}")
    except socket.gaierror:
        pass
    return parsed


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _safe_fetch(
    raw_url: str,
    allow_localhost: bool = False,
    max_bytes: int = 768 * 1024,
    timeout: float = 8.0,
) -> tuple[str, int, dict[str, str], bytes]:
    current = raw_url
    opener = urllib.request.build_opener(_NoRedirect())
    for hop in range(6):
        _assert_safe_url(current, allow_localhost=allow_localhost)
        req = urllib.request.Request(
            current,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/javascript,*/*;q=0.8",
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                headers = {k.lower(): v.strip() for k, v in resp.headers.items()}
                body = resp.read(max_bytes)
                return current, status, headers, body
        except urllib.error.HTTPError as err:
            if 300 <= err.code < 400 and err.headers.get("Location"):
                if hop >= 5:
                    raise RuntimeError("Too many redirects") from err
                current = urllib.parse.urljoin(current, err.headers["Location"])
                continue
            headers = {k.lower(): v.strip() for k, v in err.headers.items()} if err.headers else {}
            return current, err.code, headers, err.read(max_bytes) if err.fp else b""
    raise RuntimeError("Unexpected redirect termination")


def _extract_attr(tag: str, name: str) -> str | None:
    m = re.search(rf'\b{name}\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))', tag, re.IGNORECASE)
    if not m:
        return None
    val = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
    return val.strip() if val is not None else None


def _classify_scope(type_attr: str | None) -> str:
    if not type_attr:
        return "executable"
    norm = type_attr.split(";")[0].strip().lower()
    if not norm or norm in (
        "text/javascript",
        "application/javascript",
        "application/ecmascript",
        "text/ecmascript",
        "module",
    ):
        return "executable"
    if norm in NON_EXECUTABLE_TYPES or norm.endswith(("+json", "+xml")):
        return "data-block"
    return "executable"


def compute_baseline_fingerprints(
    scripts: list[dict[str, Any]],
    monitored_headers: dict[str, str | None],
) -> dict[str, str]:
    canonical_scripts = [
        {
            "declaredIntegrity": s.get("declaredIntegrity"),
            "id": s["id"],
            "kind": s["kind"],
            "sha256": s.get("sha256"),
            "sha384": s.get("sha384"),
            "src": s.get("src"),
        }
        for s in scripts
        if s.get("executionScope") == "executable"
    ]
    canonical_scripts.sort(key=lambda x: f"{x['id']}|{x['sha384'] or ''}|{x['sha256'] or ''}")
    canonical_headers = {
        k: (
            monitored_headers.get(k).strip()
            if isinstance(monitored_headers.get(k), str) and monitored_headers.get(k).strip()
            else None
        )
        for k in MONITORED_HEADER_KEYS
    }
    scripts_fp = f"sha256:{_sha256_hex(canonical_json(canonical_scripts))}"
    headers_fp = f"sha256:{_sha256_hex(canonical_json(canonical_headers))}"
    baseline_fp = f"sha256:{_sha256_hex(canonical_json({'schema': 'pci643-baseline/v1', 'scriptsFingerprint': scripts_fp, 'headersFingerprint': headers_fp}))}"
    return {
        "scriptsFingerprint": scripts_fp,
        "headersFingerprint": headers_fp,
        "baselineFingerprint": baseline_fp,
    }


def scan_url(target_url: str, probe_external: bool = True, allow_localhost: bool = False) -> dict[str, Any]:
    final_url, _status, headers, raw_bytes = _safe_fetch(target_url, allow_localhost=allow_localhost)
    html = COMMENT_RE.sub("", raw_bytes.decode("utf-8", errors="replace"))
    parsed_page = urllib.parse.urlparse(final_url)
    page_origin = f"{parsed_page.scheme}://{parsed_page.netloc}"
    page_host = (parsed_page.hostname or "").lower()

    monitored_headers = {k: (headers.get(k) or None) for k in MONITORED_HEADER_KEYS}
    scripts: list[dict[str, Any]] = []
    inline_counts: dict[str, int] = {}

    for match in SCRIPT_RE.finditer(html):
        open_tag = f"<script{match.group(1)}>"
        body = match.group(2)
        type_attr = _extract_attr(open_tag, "type")
        scope = _classify_scope(type_attr)
        raw_src = _extract_attr(open_tag, "src")
        declared_sri = _extract_attr(open_tag, "integrity")

        if raw_src:
            resolved = urllib.parse.urldefrag(urllib.parse.urljoin(final_url, raw_src))[0]
            pu = urllib.parse.urlparse(resolved)
            origin = f"{pu.scheme}://{pu.netloc}" if pu.scheme and pu.netloc else None
            host = (pu.hostname or "").lower()
            category = "first-party" if host == page_host else "unverified-third-party"
            sha256 = None
            sha384 = None
            sri_status = "missing" if scope == "executable" else "not-applicable"
            if probe_external and scope == "executable" and resolved.startswith(("http://", "https://")):
                try:
                    _, ext_status, _, ext_bytes = _safe_fetch(
                        resolved,
                        allow_localhost=allow_localhost,
                        max_bytes=256 * 1024,
                        timeout=5.0,
                    )
                    if 200 <= ext_status < 300 and ext_bytes:
                        h = _compute_hashes(ext_bytes)
                        sha256, sha384 = h["sha256"], h["sha384"]
                        if declared_sri:
                            tokens = declared_sri.split()
                            sri_status = "valid" if (sha384 in tokens or sha256 in tokens) else "mismatch"
                except Exception:
                    if declared_sri:
                        sri_status = "unverified-fetch"
            scripts.append(
                {
                    "id": f"ext:{resolved}",
                    "kind": "external",
                    "executionScope": scope,
                    "src": resolved,
                    "origin": origin,
                    "category": category,
                    "vendor": "First-Party Application" if category == "first-party" else None,
                    "sha256": sha256,
                    "sha384": sha384,
                    "declaredIntegrity": declared_sri,
                    "sriStatus": sri_status,
                    "authorizationStatus": "Authorized" if category == "first-party" else "Pending Review",
                    "businessJustification": "Document Req 6.4.3 business justification.",
                    "integrityMethod": "SHA-384 SRI Verified" if sri_status == "valid" else "Baseline SHA-384 / Needs SRI",
                }
            )
        elif body.strip():
            h = _compute_hashes(body.encode("utf-8"))
            cnt = inline_counts.get(h["sha256Hex"], 0) + 1
            inline_counts[h["sha256Hex"]] = cnt
            sid = f"inline:{h['sha256Hex'][:16]}" if cnt == 1 else f"inline:{h['sha256Hex'][:16]}#{cnt}"
            scripts.append(
                {
                    "id": sid,
                    "kind": "inline",
                    "executionScope": scope,
                    "src": None,
                    "origin": page_origin,
                    "category": "first-party",
                    "vendor": "First-Party Inline Script" if scope == "executable" else "Data Block",
                    "sha256": h["sha256"],
                    "sha384": h["sha384"],
                    "declaredIntegrity": None,
                    "sriStatus": "not-applicable",
                    "authorizationStatus": "Pending Review" if scope == "executable" else "Authorized",
                    "businessJustification": "Inline script — document purpose and pin SHA-384 in CSP.",
                    "integrityMethod": "CSP SHA-384 Inline Hash + Baseline Monitor",
                }
            )

    fps = compute_baseline_fingerprints(scripts, monitored_headers)
    return {
        "schemaVersion": "pci643-baseline/v1",
        "capturedAt": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "targetUrl": target_url,
        "finalUrl": final_url,
        **fps,
        "monitoredHeaders": monitored_headers,
        "scripts": scripts,
    }


def diff_snapshots(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    changes: list[dict[str, Any]] = []
    base_scripts = {s["id"]: s for s in baseline.get("scripts", []) if s.get("executionScope") == "executable"}
    curr_scripts = {s["id"]: s for s in current.get("scripts", []) if s.get("executionScope") == "executable"}

    for sid, curr in curr_scripts.items():
        prev = base_scripts.get(sid)
        subj = curr["src"] if curr["kind"] == "external" and curr.get("src") else f"{sid} (inline)"
        if not prev:
            changes.append(
                {
                    "code": "UNAUTHORIZED_SCRIPT_ADDED",
                    "severity": "critical",
                    "requirement": "6.4.3",
                    "subject": subj,
                    "summary": "New unauthorized script detected.",
                }
            )
            continue
        p_hash = prev.get("sha384") or prev.get("sha256")
        c_hash = curr.get("sha384") or curr.get("sha256")
        if p_hash and c_hash and p_hash != c_hash:
            changes.append(
                {
                    "code": "SCRIPT_HASH_MODIFIED",
                    "severity": "critical",
                    "requirement": "11.6.1",
                    "subject": subj,
                    "summary": "Script cryptographic hash mutated.",
                }
            )
        if prev.get("declaredIntegrity") != curr.get("declaredIntegrity"):
            changes.append(
                {
                    "code": "SCRIPT_SRI_CHANGED",
                    "severity": "critical" if prev.get("declaredIntegrity") and not curr.get("declaredIntegrity") else "high",
                    "requirement": "6.4.3",
                    "subject": subj,
                    "summary": "Declared SRI integrity changed or removed.",
                }
            )

    for sid, prev in base_scripts.items():
        if sid not in curr_scripts:
            subj = prev["src"] if prev["kind"] == "external" and prev.get("src") else f"{sid} (inline)"
            changes.append(
                {
                    "code": "SCRIPT_REMOVED",
                    "severity": "info",
                    "requirement": "6.4.3",
                    "subject": subj,
                    "summary": "Previously inventoried script removed.",
                }
            )

    bh = baseline.get("monitoredHeaders") or {}
    ch = current.get("monitoredHeaders") or {}
    for k in MONITORED_HEADER_KEYS:
        before, after = bh.get(k), ch.get(k)
        if before == after:
            continue
        is_crit = k in CRITICAL_SECURITY_HEADERS
        if before and not after:
            changes.append(
                {
                    "code": "SECURITY_HEADER_REMOVED",
                    "severity": "critical" if is_crit else "high",
                    "requirement": "11.6.1",
                    "subject": k,
                    "summary": f"Header '{k}' removed.",
                }
            )
        elif not before and after:
            changes.append(
                {
                    "code": "SECURITY_HEADER_ADDED",
                    "severity": "info",
                    "requirement": "11.6.1",
                    "subject": k,
                    "summary": f"Header '{k}' added.",
                }
            )
        else:
            changes.append(
                {
                    "code": "SECURITY_HEADER_MODIFIED",
                    "severity": "high" if is_crit else "warning",
                    "requirement": "11.6.1",
                    "subject": k,
                    "summary": f"Header '{k}' modified.",
                }
            )

    crit = sum(1 for c in changes if c["severity"] == "critical")
    high = sum(1 for c in changes if c["severity"] == "high")
    warn = sum(1 for c in changes if c["severity"] == "warning")
    info = sum(1 for c in changes if c["severity"] == "info")
    verdict = (
        "TAMPER_DETECTED"
        if (crit or high)
        else ("WARN" if (warn or info or baseline.get("baselineFingerprint") != current.get("baselineFingerprint")) else "PASS")
    )
    return {
        "ok": True,
        "verdict": verdict,
        "exitCode": 1 if verdict == "TAMPER_DETECTED" else 0,
        "fingerprintMatch": baseline.get("baselineFingerprint") == current.get("baselineFingerprint") and not changes,
        "counts": {"totalChanges": len(changes), "critical": crit, "high": high, "warning": warn, "info": info},
        "changes": changes,
    }


def _csv_cell(raw: Any) -> str:
    s = re.sub(r"\r?\n", " ", "" if raw is None else str(raw))
    if CSV_FORMULA_RE.match(s):
        s = f"'{s}"
    if "," in s or '"' in s:
        return '"' + s.replace('"', '""') + '"'
    return s


def build_csv(snapshot: dict[str, Any]) -> str:
    header = [
        "Script ID",
        "Kind",
        "Scope",
        "Category",
        "Vendor",
        "Source URL",
        "Authorization Status",
        "Business Justification (Req 6.4.3)",
        "SRI Status",
        "SHA-384",
        "SHA-256",
        "Captured UTC",
    ]
    rows = [",".join(_csv_cell(col) for col in header)]
    for s in snapshot.get("scripts", []):
        rows.append(
            ",".join(
                _csv_cell(val)
                for val in (
                    s.get("id"),
                    s.get("kind"),
                    s.get("executionScope"),
                    s.get("category"),
                    s.get("vendor") or "Unknown",
                    s.get("src") or "(inline)",
                    s.get("authorizationStatus"),
                    s.get("businessJustification"),
                    s.get("sriStatus"),
                    s.get("sha384") or "",
                    s.get("sha256") or "",
                    snapshot.get("capturedAt") or "",
                )
            )
        )
    return "\r\n".join(rows) + "\r\n"


def _should_fail(diff: dict[str, Any], fail_on: str) -> bool:
    counts = diff["counts"]
    level = (fail_on or "high").lower()
    if level == "critical":
        return counts["critical"] > 0
    if level in ("warn", "warning"):
        return counts["critical"] > 0 or counts["high"] > 0 or counts["warning"] > 0
    return counts["critical"] > 0 or counts["high"] > 0


def _ensure_parent_dir(file_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(file_path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pci643",
        description="PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 Payment-Page Script & Header Integrity CLI",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("scan", "init"):
        p = sub.add_parser(name)
        p.add_argument("--url", required=True)
        p.add_argument("--out")
        p.add_argument("--csv")
        p.add_argument("--no-probe", action="store_true")
        p.add_argument("--allow-localhost", action="store_true")

    pc = sub.add_parser("check")
    pc.add_argument("--url", required=True)
    pc.add_argument("--baseline", required=True)
    pc.add_argument("--fail-on", choices=("critical", "high", "warn"), default="high")
    pc.add_argument("--no-probe", action="store_true")
    pc.add_argument("--allow-localhost", action="store_true")
    pc.add_argument("--json", action="store_true")

    pd = sub.add_parser("diff")
    pd.add_argument("--baseline", required=True)
    pd.add_argument("--current", required=True)
    pd.add_argument("--fail-on", choices=("critical", "high", "warn"), default="high")
    pd.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd in ("scan", "init"):
            snap = scan_url(args.url, probe_external=not args.no_probe, allow_localhost=args.allow_localhost)
            if args.out:
                _ensure_parent_dir(args.out)
                with open(args.out, "w", encoding="utf-8") as fh:
                    json.dump(snap, fh, indent=2)
                    fh.write("\n")
            if args.csv:
                _ensure_parent_dir(args.csv)
                with open(args.csv, "w", encoding="utf-8", newline="") as fh:
                    fh.write(build_csv(snap))
            if args.out:
                print(f"[pci643] Baseline saved to {args.out} ({snap['baselineFingerprint']})")
            else:
                print(json.dumps(snap, indent=2))
            return 0

        with open(args.baseline, "r", encoding="utf-8") as fh:
            baseline = json.load(fh)
        if args.cmd == "diff":
            with open(args.current, "r", encoding="utf-8") as fh:
                current = json.load(fh)
        else:
            current = scan_url(args.url, probe_external=not args.no_probe, allow_localhost=args.allow_localhost)
        res = diff_snapshots(baseline, current)
        res["exitCode"] = 1 if _should_fail(res, args.fail_on) else 0
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[pci643] Verdict: {res['verdict']} (exit {res['exitCode']}) | Changes: {res['counts']['totalChanges']}")
            for c in res["changes"]:
                print(f"  - [{c['severity'].upper()}][Req {c['requirement']}] {c['code']}: {c['subject']}")
        return int(res["exitCode"])
    except Exception as exc:
        print(f"[pci643] ERROR: {exc}", file=sys.stderr)
        return 2
