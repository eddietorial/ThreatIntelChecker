#!/usr/bin/env python3
"""
threat_intel_checker.py
Multi-Source Threat Intelligence Checker

Author  : Geoffrey Edmund Moraes
Version : 1.1.0
License : MIT

Checks IP addresses, domains, URLs, and SHA256 file hashes against
multiple free threat intelligence sources. Output is Splunk-friendly
key=value pairs (one event per line) suitable for SIEM ingestion.

Supported sources (free tier):
    VirusTotal v3       - IP, domain, URL, SHA256  (API key required)
    AbuseIPDB v2        - IP                        (API key required)
    URLScan.io          - URL, domain               (API key required)
    Shodan InternetDB   - IP                        (no key)
    IPinfo.io           - IP                        (no key, basic data)
    GreyNoise Community - IP                        (no key)
    CIRCL hashlookup    - SHA256                    (no key)
    OS: dig/nslookup    - domain, URL               (no key)
    OS: whois           - IP, domain                (no key)

"""

import re
import sys
import time
import socket
import argparse
import ipaddress
import subprocess
import configparser
import urllib.parse
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print(
        "ERROR: 'requests' library not found. "
        "Install with: pip install requests",
        file=sys.stderr
    )
    sys.exit(1)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERSION     = "1.1.0"
SCRIPT_NAME = "ThreatIntelChecker"
HOSTNAME    = socket.gethostname()
TIMEOUT     = 15  # seconds per HTTP request
MAX_WORKERS = 5   # concurrent API threads

# ---------------------------------------------------------------------------
# HTTP session with retry logic
# ---------------------------------------------------------------------------

def _build_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=2,
        backoff_factor=1,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    # abuse.ch APIs (ThreatFox, URLhaus, MalwareBazaar) sit behind Cloudflare,
    # which blocks the default python-requests User-Agent with a 401/403.
    # A descriptive but non-browser UA is sufficient to pass the check.
    session.headers.update({
        "User-Agent": (
            f"ThreatIntelChecker/{VERSION} "
            "(SOC Automation Tool; github.com/yourhandle/ThreatIntelChecker)"
        )
    })
    return session

SESSION = _build_session()

# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------

def load_config(config_path: str = "threat_intel.conf") -> dict:
    """
    Load API keys from config file, then override with environment variables.
    Environment variables always take precedence.
    """
    import os

    keys = {
        "VT_API_KEY":       "",
        "ABUSEIPDB_API_KEY": "",
        "URLSCAN_API_KEY":  "",
    }

    if Path(config_path).exists():
        parser = configparser.ConfigParser()
        parser.read(config_path)
        section = "API_KEYS"
        if parser.has_section(section):
            for k in keys:
                keys[k] = parser.get(section, k, fallback="")
    else:
        print(
            f"INFO: Config file '{config_path}' not found. "
            "Falling back to environment variables only.",
            file=sys.stderr
        )

    for k in keys:
        env_val = os.environ.get(k, "").strip()
        if env_val:
            keys[k] = env_val

    return keys

# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

_RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_RE_URL    = re.compile(r"^https?://[^\s]+$", re.IGNORECASE)
_RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)

def classify_indicator(raw: str) -> tuple:
    """
    Classify and validate a raw indicator string.

    Returns:
        (indicator_type, normalized_value)
        indicator_type is one of:
            'sha256', 'url', 'ip', 'ip_private', 'domain', or None
        None means the value did not match any expected pattern.
    """
    value = raw.strip()

    if not value:
        return (None, None)

    # SHA256 - check first to avoid misclassifying hex strings as domains
    if _RE_SHA256.match(value):
        return ("sha256", value.lower())

    # URL
    if _RE_URL.match(value):
        try:
            parsed = urllib.parse.urlparse(value)
            if parsed.scheme in ("http", "https") and parsed.netloc:
                return ("url", value)
        except Exception:
            pass
        return (None, None)

    # IPv4
    ipv4_pattern = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
    if ipv4_pattern.match(value):
        try:
            ip = ipaddress.IPv4Address(value)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_link_local
            ):
                return ("ip_private", value)
            return ("ip", value)
        except ValueError:
            return (None, None)

    # IPv6
    try:
        ip6 = ipaddress.IPv6Address(value)
        if (
            ip6.is_private
            or ip6.is_loopback
            or ip6.is_reserved
            or ip6.is_multicast
            or ip6.is_link_local
        ):
            return ("ip_private", value)
        return ("ip", value)
    except ValueError:
        pass

    # Domain
    if _RE_DOMAIN.match(value) and ".." not in value:
        return ("domain", value.lower())

    return (None, None)

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _escape_kv_value(v: str) -> str:
    """Quote a value if it contains spaces, equals signs, or quotes."""
    v = str(v).strip()
    if any(ch in v for ch in (' ', '=', '"', ',')):
        v = '"' + v.replace('\\', '\\\\').replace('"', '\\"') + '"'
    return v if v else '""'


def emit_event(
    indicator_type: str,
    indicator: str,
    source: str,
    fields: dict,
    verdict: str = "unknown"
) -> None:
    """
    Print a single SIEM event to stdout as Splunk-friendly key=value pairs.
    One event per line. All other script output goes to stderr.
    """
    base = {
        "timestamp":      _now_iso(),
        "host":           HOSTNAME,
        "app":            SCRIPT_NAME,
        "version":        VERSION,
        "indicator_type": indicator_type,
        "indicator":      indicator,
        "source":         source,
        "verdict":        verdict,
    }
    base.update(fields)

    parts = [f"{k}={_escape_kv_value(v)}" for k, v in base.items()]
    print(" ".join(parts), flush=True)


def emit_error(
    indicator_type: str,
    indicator: str,
    source: str,
    error_msg: str
) -> None:
    emit_event(
        indicator_type,
        indicator,
        source,
        {"error": error_msg},
        verdict="error"
    )

# ---------------------------------------------------------------------------
# OS-level enrichment (no API key required)
# ---------------------------------------------------------------------------

def _run(cmd: list, timeout: int = 12) -> str | None:
    """Execute a system command and return stdout, or None on failure."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None


def os_dns_lookup(target: str) -> dict:
    """
    Resolve a hostname or reverse-resolve an IP using dig (preferred) or
    nslookup (Windows fallback). Returns a dict of enrichment fields.
    """
    fields = {}

    # dig is available on Linux and FreeBSD out of the box
    out = _run(["dig", "+short", target, "A"])
    if not out:
        out = _run(["dig", "+short", "-x", target])  # reverse lookup
    if not out:
        # Windows / minimal environments: fall back to nslookup
        out = _run(["nslookup", target])
        if out:
            # Extract addresses from nslookup output
            found = re.findall(r"Address(?:es)?:\s*([^\n\r]+)", out)
            if found:
                fields["dns_resolved"] = found[-1].strip()[:200]
        return fields

    resolved = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if resolved:
        fields["dns_resolved"] = ",".join(resolved[:10])

    return fields


def os_whois(indicator: str) -> dict:
    """
    Run whois and extract registration metadata.
    Returns an empty dict if whois is not installed.
    """
    fields = {}
    out = _run(["whois", indicator], timeout=20)
    if not out:
        return fields

    patterns = {
        "whois_registrar":  r"(?im)^Registrar:\s*(.+)",
        "whois_created":    r"(?im)^(?:Creation Date|Created(?:\s+On)?|Registered):\s*(.+)",
        "whois_expires":    r"(?im)^(?:Registry Expiry Date|Expir(?:ation|es|y) Date?):\s*(.+)",
        "whois_country":    r"(?im)^country:\s*(.+)",
        "whois_org":        r"(?im)^(?:org-name|OrgName|Organisation|Organization):\s*(.+)",
        "whois_netname":    r"(?im)^netname:\s*(.+)",
        "whois_cidr":       r"(?im)^(?:CIDR|inetnum|NetRange):\s*(.+)",
    }

    for field, pattern in patterns.items():
        match = re.search(pattern, out)
        if match:
            fields[field] = match.group(1).strip()[:120]

    return fields

# ---------------------------------------------------------------------------
# API: VirusTotal v3
# ---------------------------------------------------------------------------

_VT_BASE = "https://www.virustotal.com/api/v3"


def _vt_get(endpoint: str, api_key: str) -> dict | None:
    try:
        r = SESSION.get(
            f"{_VT_BASE}/{endpoint}",
            headers={"x-apikey": api_key},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            return r.json()
        if r.status_code == 404:
            return {"_not_found": True}
        return None
    except requests.RequestException:
        return None


def _vt_verdict(stats: dict) -> str:
    if stats.get("malicious", 0) > 0:
        return "malicious"
    if stats.get("suspicious", 0) > 0:
        return "suspicious"
    if stats.get("harmless", 0) > 0 or stats.get("undetected", 0) > 0:
        return "clean"
    return "unknown"


def check_vt_ip(ip: str, api_key: str) -> None:
    if not api_key:
        return
    data = _vt_get(f"ip_addresses/{ip}", api_key)
    if not data:
        emit_error("ip", ip, "virustotal", "request_failed")
        return
    if data.get("_not_found"):
        emit_event("ip", ip, "virustotal", {"result": "not_found"}, "unknown")
        return

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    emit_event("ip", ip, "virustotal", {
        "vt_malicious":   stats.get("malicious", 0),
        "vt_suspicious":  stats.get("suspicious", 0),
        "vt_harmless":    stats.get("harmless", 0),
        "vt_undetected":  stats.get("undetected", 0),
        "vt_country":     attrs.get("country", ""),
        "vt_asn":         attrs.get("asn", ""),
        "vt_as_owner":    attrs.get("as_owner", ""),
        "vt_reputation":  attrs.get("reputation", ""),
    }, _vt_verdict(stats))


def check_vt_domain(domain: str, api_key: str) -> None:
    if not api_key:
        return
    data = _vt_get(f"domains/{domain}", api_key)
    if not data:
        emit_error("domain", domain, "virustotal", "request_failed")
        return
    if data.get("_not_found"):
        emit_event("domain", domain, "virustotal", {"result": "not_found"}, "unknown")
        return

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    cats  = attrs.get("categories", {})

    emit_event("domain", domain, "virustotal", {
        "vt_malicious":   stats.get("malicious", 0),
        "vt_suspicious":  stats.get("suspicious", 0),
        "vt_harmless":    stats.get("harmless", 0),
        "vt_undetected":  stats.get("undetected", 0),
        "vt_reputation":  attrs.get("reputation", ""),
        "vt_categories":  ",".join(list(cats.values())[:5]),
        "vt_registrar":   attrs.get("registrar", ""),
        "vt_creation_date": attrs.get("creation_date", ""),
    }, _vt_verdict(stats))


def check_vt_url(url: str, api_key: str) -> None:
    if not api_key:
        return
    import base64
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    data = _vt_get(f"urls/{url_id}", api_key)
    if not data:
        emit_error("url", url, "virustotal", "request_failed")
        return
    if data.get("_not_found"):
        emit_event("url", url, "virustotal", {"result": "not_found"}, "unknown")
        return

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    emit_event("url", url, "virustotal", {
        "vt_malicious":   stats.get("malicious", 0),
        "vt_suspicious":  stats.get("suspicious", 0),
        "vt_harmless":    stats.get("harmless", 0),
        "vt_undetected":  stats.get("undetected", 0),
        "vt_final_url":   attrs.get("last_final_url", "")[:200],
        "vt_title":       attrs.get("title", "")[:100],
        "vt_categories":  ",".join(list(attrs.get("categories", {}).values())[:5]),
    }, _vt_verdict(stats))


def check_vt_hash(sha256: str, api_key: str) -> None:
    if not api_key:
        return
    data = _vt_get(f"files/{sha256}", api_key)
    if not data:
        emit_error("sha256", sha256, "virustotal", "request_failed")
        return
    if data.get("_not_found"):
        emit_event("sha256", sha256, "virustotal", {"result": "not_found"}, "unknown")
        return

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    emit_event("sha256", sha256, "virustotal", {
        "vt_malicious":       stats.get("malicious", 0),
        "vt_suspicious":      stats.get("suspicious", 0),
        "vt_harmless":        stats.get("harmless", 0),
        "vt_undetected":      stats.get("undetected", 0),
        "vt_file_type":       attrs.get("type_description", ""),
        "vt_file_name":       ",".join(attrs.get("names", [])[:3]),
        "vt_file_size":       attrs.get("size", ""),
        "vt_meaningful_name": attrs.get("meaningful_name", ""),
        "vt_first_seen":      attrs.get("first_submission_date", ""),
        "vt_last_seen":       attrs.get("last_analysis_date", ""),
    }, _vt_verdict(stats))

# ---------------------------------------------------------------------------
# API: AbuseIPDB v2
# ---------------------------------------------------------------------------

def check_abuseipdb(ip: str, api_key: str) -> None:
    if not api_key:
        return
    try:
        r = SESSION.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT
        )
        if r.status_code != 200:
            emit_error("ip", ip, "abuseipdb", f"http_{r.status_code}")
            return

        d = r.json().get("data", {})
        score = d.get("abuseConfidenceScore", 0)

        verdict = "clean"
        if score >= 75:
            verdict = "malicious"
        elif score >= 25:
            verdict = "suspicious"

        emit_event("ip", ip, "abuseipdb", {
            "abuseipdb_score":              score,
            "abuseipdb_total_reports":      d.get("totalReports", 0),
            "abuseipdb_num_distinct_users": d.get("numDistinctUsers", 0),
            "abuseipdb_country":            d.get("countryCode", ""),
            "abuseipdb_isp":                d.get("isp", "")[:100],
            "abuseipdb_usage_type":         d.get("usageType", ""),
            "abuseipdb_domain":             d.get("domain", ""),
            "abuseipdb_is_tor":             d.get("isTor", False),
            "abuseipdb_last_reported":      d.get("lastReportedAt", ""),
        }, verdict)

    except requests.RequestException as exc:
        emit_error("ip", ip, "abuseipdb", str(exc))

# ---------------------------------------------------------------------------
# API: Shodan InternetDB (no key)
# ---------------------------------------------------------------------------

def check_shodan_internetdb(ip: str) -> None:
    try:
        r = SESSION.get(
            f"https://internetdb.shodan.io/{ip}",
            timeout=TIMEOUT
        )
        if r.status_code == 404:
            emit_event("ip", ip, "shodan_internetdb", {"result": "not_found"}, "unknown")
            return
        if r.status_code != 200:
            emit_error("ip", ip, "shodan_internetdb", f"http_{r.status_code}")
            return

        d = r.json()
        vulns = d.get("vulns", [])
        verdict = "suspicious" if vulns else "clean"

        emit_event("ip", ip, "shodan_internetdb", {
            "shodan_open_ports": ",".join(str(p) for p in d.get("ports", [])[:20]),
            "shodan_hostnames":  ",".join(d.get("hostnames", [])[:5]),
            "shodan_vulns":      ",".join(vulns[:10]),
            "shodan_cpes":       ",".join(d.get("cpes", [])[:5]),
            "shodan_tags":       ",".join(d.get("tags", [])),
        }, verdict)

    except requests.RequestException as exc:
        emit_error("ip", ip, "shodan_internetdb", str(exc))

# ---------------------------------------------------------------------------
# API: IPinfo.io (no key for basic data)
# ---------------------------------------------------------------------------

def check_ipinfo(ip: str) -> None:
    try:
        r = SESSION.get(
            f"https://ipinfo.io/{ip}/json",
            timeout=TIMEOUT
        )
        if r.status_code != 200:
            emit_error("ip", ip, "ipinfo", f"http_{r.status_code}")
            return

        d = r.json()
        emit_event("ip", ip, "ipinfo", {
            "ipinfo_org":      d.get("org", "")[:100],
            "ipinfo_country":  d.get("country", ""),
            "ipinfo_region":   d.get("region", ""),
            "ipinfo_city":     d.get("city", ""),
            "ipinfo_timezone": d.get("timezone", ""),
            "ipinfo_hostname": d.get("hostname", ""),
            "ipinfo_bogon":    d.get("bogon", False),
        }, "unknown")

    except requests.RequestException as exc:
        emit_error("ip", ip, "ipinfo", str(exc))

# ---------------------------------------------------------------------------
# API: GreyNoise Community (no key)
# ---------------------------------------------------------------------------

def check_greynoise(ip: str) -> None:
    """
    GreyNoise Community API classifies IPs as noise (internet scanners/crawlers),
    riot (known benign infrastructure), or malicious.
    No API key is required for the community endpoint.
    """
    try:
        r = SESSION.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            timeout=TIMEOUT
        )
        if r.status_code == 404:
            # IP not observed by GreyNoise - not necessarily malicious
            emit_event("ip", ip, "greynoise", {"result": "not_observed"}, "unknown")
            return
        if r.status_code != 200:
            emit_error("ip", ip, "greynoise", f"http_{r.status_code}")
            return

        d = r.json()
        classification = d.get("classification", "unknown")

        verdict = "unknown"
        if classification == "malicious":
            verdict = "malicious"
        elif classification == "benign":
            verdict = "clean"
        elif d.get("noise") and not d.get("riot"):
            # Noise = active internet scanner; suspicious but not confirmed malicious
            verdict = "suspicious"

        emit_event("ip", ip, "greynoise", {
            "gn_noise":          d.get("noise", False),
            "gn_riot":           d.get("riot", False),
            "gn_classification": classification,
            "gn_name":           d.get("name", "")[:100],
            "gn_last_seen":      d.get("last_seen", ""),
            "gn_message":        d.get("message", "")[:200],
        }, verdict)

    except requests.RequestException as exc:
        emit_error("ip", ip, "greynoise", str(exc))

# ---------------------------------------------------------------------------
# API: CIRCL hashlookup (no key)
# ---------------------------------------------------------------------------

def check_circl_hashlookup(sha256: str) -> None:
    """
    CIRCL hashlookup is backed by the NIST National Software Reference Library
    (NSRL) and other trusted datasets. It catalogues known CLEAN software hashes.

    A hit means the file is a known-clean, catalogued application.
    A 404 (not found) means the file is not in the clean-software database;
    combined with a VirusTotal malicious verdict it becomes strong confirmation.
    """
    try:
        r = SESSION.get(
            f"https://hashlookup.circl.lu/lookup/sha256/{sha256}",
            timeout=TIMEOUT
        )
        if r.status_code == 404:
            emit_event(
                "sha256", sha256, "circl_hashlookup",
                {"result": "not_in_known_clean_db",
                 "note": "not_catalogued_as_clean_software"},
                "unknown"
            )
            return
        if r.status_code != 200:
            emit_error("sha256", sha256, "circl_hashlookup", f"http_{r.status_code}")
            return

        d = r.json()
        emit_event("sha256", sha256, "circl_hashlookup", {
            "circl_file_name":   d.get("FileName", "")[:200],
            "circl_file_size":   d.get("FileSize", ""),
            "circl_product":     d.get("ProductCode", ""),
            "circl_os":          d.get("OpSystemCode", ""),
            "circl_known_clean": "true",
        }, "clean")

    except requests.RequestException as exc:
        emit_error("sha256", sha256, "circl_hashlookup", str(exc))



def check_urlscan(indicator: str, ioc_type: str, api_key: str) -> None:
    if not api_key:
        return
    try:
        query = (
            f"domain:{indicator}"
            if ioc_type == "domain"
            else f"page.url:{indicator}"
        )
        r = SESSION.get(
            "https://urlscan.io/api/v1/search/",
            headers={"API-Key": api_key},
            params={"q": query, "size": 1},
            timeout=TIMEOUT
        )
        if r.status_code != 200:
            emit_error(ioc_type, indicator, "urlscan", f"http_{r.status_code}")
            return

        results = r.json().get("results", [])
        if not results:
            emit_event(ioc_type, indicator, "urlscan", {"result": "not_found"}, "unknown")
            return

        entry    = results[0]
        page     = entry.get("page", {})
        verdicts = entry.get("verdicts", {}).get("overall", {})
        score    = verdicts.get("score", 0)

        verdict = "clean"
        if verdicts.get("malicious"):
            verdict = "malicious"
        elif score > 50:
            verdict = "suspicious"

        emit_event(ioc_type, indicator, "urlscan", {
            "urlscan_score":      score,
            "urlscan_malicious":  verdicts.get("malicious", False),
            "urlscan_categories": ",".join(verdicts.get("categories", [])),
            "urlscan_country":    page.get("country", ""),
            "urlscan_server":     page.get("server", "")[:100],
            "urlscan_ip":         page.get("ip", ""),
            "urlscan_title":      page.get("title", "")[:100],
            "urlscan_scan_id":    entry.get("_id", ""),
        }, verdict)

    except requests.RequestException as exc:
        emit_error(ioc_type, indicator, "urlscan", str(exc))

# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def check_indicator(indicator: str, itype: str, config: dict) -> None:
    """Dispatch all relevant source checks for a single indicator."""
    vt_key      = config.get("VT_API_KEY", "")
    abuse_key   = config.get("ABUSEIPDB_API_KEY", "")
    urlscan_key = config.get("URLSCAN_API_KEY", "")

    if itype == "ip":
        dns = os_dns_lookup(indicator)
        if dns:
            emit_event("ip", indicator, "os_dns", dns, "unknown")

        whois = os_whois(indicator)
        if whois:
            emit_event("ip", indicator, "os_whois", whois, "unknown")

        check_vt_ip(indicator, vt_key)
        check_abuseipdb(indicator, abuse_key)
        check_shodan_internetdb(indicator)
        check_ipinfo(indicator)
        check_greynoise(indicator)

    elif itype == "domain":
        dns = os_dns_lookup(indicator)
        if dns:
            emit_event("domain", indicator, "os_dns", dns, "unknown")

        whois = os_whois(indicator)
        if whois:
            emit_event("domain", indicator, "os_whois", whois, "unknown")

        check_vt_domain(indicator, vt_key)
        check_urlscan(indicator, "domain", urlscan_key)

    elif itype == "url":
        parsed = urllib.parse.urlparse(indicator)
        if parsed.netloc:
            dns = os_dns_lookup(parsed.netloc)
            if dns:
                emit_event("url", indicator, "os_dns", dns, "unknown")

        check_vt_url(indicator, vt_key)
        check_urlscan(indicator, "url", urlscan_key)

    elif itype == "sha256":
        check_vt_hash(indicator, vt_key)
        check_circl_hashlookup(indicator)


def run_checks(raw_indicators: list, config: dict) -> None:
    """Validate all indicators, then run checks concurrently."""
    tasks = []

    for raw in raw_indicators:
        itype, normalized = classify_indicator(raw)

        if itype == "ip_private":
            emit_event(
                "ip_private", raw, "validation",
                {"note": "private_reserved_or_loopback_address_skipped"},
                "skip"
            )
            continue

        if itype is None:
            emit_event(
                "unknown", raw, "validation",
                {"error": "unrecognized_or_malformed_indicator"},
                "error"
            )
            continue

        tasks.append((normalized, itype))

    if not tasks:
        return

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {
            pool.submit(check_indicator, ind, itype, config): (ind, itype)
            for ind, itype in tasks
        }
        for future in as_completed(futures):
            ind, itype = futures[future]
            try:
                future.result()
            except Exception as exc:
                emit_error(itype, ind, "orchestrator", str(exc))

# ---------------------------------------------------------------------------
# Interactive menu
# ---------------------------------------------------------------------------

def _menu_api_status(config: dict) -> None:
    print("\nAPI Key Status:", file=sys.stderr)
    for k, v in config.items():
        status = "loaded" if v else "MISSING (checks using this key will be skipped)"
        print(f"  {k}: {status}", file=sys.stderr)


def run_menu(config: dict) -> None:
    """Interactive menu-driven mode. Prompts go to stderr; events to stdout."""
    banner = (
        "\n" + "=" * 60 + "\n"
        f"  {SCRIPT_NAME} v{VERSION}\n"
        "  Multi-Source Threat Intelligence Checker\n"
        "  Output: Splunk key=value (stdout)\n"
        + "=" * 60
    )
    print(banner, file=sys.stderr)

    while True:
        print(
            "\nOptions:\n"
            "  [1] Check a single indicator\n"
            "  [2] Check multiple indicators (space or comma separated)\n"
            "  [3] Check indicators from a file (one per line)\n"
            "  [4] Show API key status\n"
            "  [0] Exit",
            file=sys.stderr
        )

        try:
            choice = input("\nSelect option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.", file=sys.stderr)
            break

        if choice == "0":
            print("Exiting.", file=sys.stderr)
            break

        elif choice == "1":
            raw = input("Enter indicator (IP, domain, URL, or SHA256 hash): ").strip()
            if raw:
                run_checks([raw], config)

        elif choice == "2":
            raw = input("Enter indicators (space or comma separated): ").strip()
            indicators = [i.strip() for i in re.split(r"[,\s]+", raw) if i.strip()]
            if indicators:
                run_checks(indicators, config)

        elif choice == "3":
            path = input("Enter path to indicator file: ").strip()
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    lines = [
                        ln.strip()
                        for ln in fh
                        if ln.strip() and not ln.startswith("#")
                    ]
                run_checks(lines, config)
            except FileNotFoundError:
                print(f"ERROR: File not found: {path}", file=sys.stderr)
            except PermissionError:
                print(f"ERROR: Permission denied: {path}", file=sys.stderr)

        elif choice == "4":
            _menu_api_status(config)

        else:
            print("Invalid option. Please enter 0, 1, 2, 3, or 4.", file=sys.stderr)

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="threat_intel_checker.py",
        description=(
            f"{SCRIPT_NAME} v{VERSION} -- "
            "Multi-source threat intelligence checker. "
            "Output is Splunk-friendly key=value pairs (stdout)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python threat_intel_checker.py -i 203.0.113.5\n"
            "  python threat_intel_checker.py -i 203.0.113.5 evil.example.com https://bad.site/payload\n"
            "  python threat_intel_checker.py -f iocs.txt\n"
            "  python threat_intel_checker.py -f iocs.txt > events.log\n"
            "  python threat_intel_checker.py --menu\n"
            "  python threat_intel_checker.py -i 1.2.3.4 --config /etc/threat_intel.conf\n"
        )
    )
    parser.add_argument(
        "-i", "--indicators",
        nargs="+",
        metavar="IOC",
        help="One or more indicators to check (IP, domain, URL, or SHA256)"
    )
    parser.add_argument(
        "-f", "--file",
        metavar="PATH",
        help="Path to a file containing indicators, one per line (# = comment)"
    )
    parser.add_argument(
        "--menu",
        action="store_true",
        help="Launch interactive menu-driven mode"
    )
    parser.add_argument(
        "--config",
        metavar="PATH",
        default="threat_intel.conf",
        help="Path to config file (default: threat_intel.conf)"
    )

    args   = parser.parse_args()
    config = load_config(args.config)

    # No arguments: default to menu
    if args.menu or (not args.indicators and not args.file):
        run_menu(config)
        return

    indicators: list = []

    if args.indicators:
        indicators.extend(args.indicators)

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                indicators.extend(
                    ln.strip()
                    for ln in fh
                    if ln.strip() and not ln.startswith("#")
                )
        except FileNotFoundError:
            print(f"ERROR: File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        except PermissionError:
            print(f"ERROR: Permission denied: {args.file}", file=sys.stderr)
            sys.exit(1)

    run_checks(indicators, config)


if __name__ == "__main__":
    main()
