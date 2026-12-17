# =============================================================================
#   virustotal.py — optional VirusTotal lookup
#
#   Disabled by default. Needs a free API key in PHANTOMEYE_VT_API_KEY.
#   When enabled, includes the looked-up IP, domain, or file hash in requests
#   to virustotal.com. The key is read at runtime and never stored or logged.
# =============================================================================

import json
import os
import urllib.error
import urllib.request
from datetime import datetime
from urllib.parse import quote

from phantomeye.core import settings
from phantomeye.core.config import VERSION, VIRUSTOTAL_ENABLED
from phantomeye.core.logger import log
from phantomeye.core.utils import is_valid_domain, is_valid_hash, is_valid_ip

_API_BASE = "https://www.virustotal.com/api/v3"
_ENDPOINTS = {"ip": "ip_addresses", "domain": "domains", "file": "files"}


def enabled() -> bool:
    """Return True when the user enabled optional VirusTotal lookup."""
    return settings.get_bool("virustotal_enabled", VIRUSTOTAL_ENABLED)


def api_key() -> str:
    """Read the free VirusTotal API key from the environment at runtime."""
    return os.environ.get("PHANTOMEYE_VT_API_KEY", "").strip()


def _valid(value: str, ioc_type: str) -> bool:
    if ioc_type == "ip":
        return is_valid_ip(value)
    if ioc_type == "domain":
        return is_valid_domain(value)
    if ioc_type == "file":
        return is_valid_hash(value)
    return False


def lookup_virustotal(value: str, ioc_type: str) -> dict:
    """Look up one IP, domain, or file hash on VirusTotal. Errors are non-fatal."""
    value = (value or "").strip().lower()
    ioc_type = (ioc_type or "").strip().lower()
    result = {"indicator": value, "type": ioc_type, "found": False}
    if not _valid(value, ioc_type):
        return {**result, "error": "VirusTotal lookup needs a valid IP, domain, or MD5/SHA-1/SHA-256 hash."}
    endpoint = _ENDPOINTS[ioc_type]
    result["link"] = f"https://www.virustotal.com/gui/{endpoint}/{value}"
    key = api_key()
    if not key:
        return {**result, "error": "PHANTOMEYE_VT_API_KEY is not set."}
    request = urllib.request.Request(
        f"{_API_BASE}/{endpoint}/{quote(value, safe='')}",
        headers={
            "x-apikey": key,
            "Accept": "application/json",
            "User-Agent": f"PhantomEye/{VERSION}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result["note"] = "No VirusTotal report found for this indicator."
            return result
        log.warning("VirusTotal lookup failed (HTTP %s) for %s", e.code, value)
        return {**result, "error": f"VirusTotal request failed (HTTP {e.code})."}
    except Exception as e:
        log.warning("VirusTotal lookup failed for %s: %s", value, e)
        return {**result, "error": f"VirusTotal request failed: {e}"}
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return {**result, "error": "VirusTotal returned invalid data."}
    attrs = (payload.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    result.update(
        {
            "found": True,
            "malicious": int(stats.get("malicious", 0) or 0),
            "suspicious": int(stats.get("suspicious", 0) or 0),
            "harmless": int(stats.get("harmless", 0) or 0),
            "undetected": int(stats.get("undetected", 0) or 0),
        }
    )
    reputation = attrs.get("reputation")
    if isinstance(reputation, (int, float)):
        result["reputation"] = int(reputation)
    last_date = attrs.get("last_analysis_date")
    if isinstance(last_date, (int, float)):
        result["last_analysis_date"] = datetime.fromtimestamp(last_date).strftime("%Y-%m-%d %H:%M:%S")
    return result


def enrich_with_virustotal(result: dict) -> dict:
    """Attach a VirusTotal section to a lookup result when the feature is enabled."""
    if not enabled() or result.get("error"):
        return result
    if result.get("type") in _ENDPOINTS:
        result["virustotal"] = lookup_virustotal(str(result.get("value") or ""), str(result["type"]))
    return result
