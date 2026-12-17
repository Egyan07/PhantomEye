# =============================================================================
#   geolocation.py — PhantomEye v1.4
#
#   IP geolocation via ipwho.is (free, HTTPS, no API key required).
#   Returns country, city, ISP, org, and AS number for a given IP.
# =============================================================================

import json
import urllib.error
import urllib.request

from phantomeye.core.config import VERSION
from phantomeye.core.logger import log

_GEO_API = "https://ipwho.is/{ip}?fields=success,country,city,connection"
_TIMEOUT = 5
_CACHE_LIMIT = 512
_geo_cache: dict[str, dict | None] = {}


def _parse(data: dict) -> dict | None:
    if not data.get("success"):
        return None
    conn = data.get("connection") or {}
    asn = conn.get("asn")
    org = conn.get("org") or "Unknown"
    return {
        "country": data.get("country") or "Unknown",
        "city": data.get("city") or "Unknown",
        "isp": conn.get("isp") or "Unknown",
        "org": org,
        "as_number": f"AS{asn} {org}" if asn else "Unknown",
    }


def geolocate_ip(ip: str) -> dict | None:
    """
    Look up geolocation for an IP address via ipwho.is.
    Results (including failures) are cached in memory to avoid repeat requests.
    Returns dict with keys: country, city, isp, org, as_number, or None on failure.
    """
    if ip in _geo_cache:
        return _geo_cache[ip]

    result = None
    try:
        url = _GEO_API.format(ip=ip)
        req = urllib.request.Request(url, headers={"User-Agent": f"PhantomEye/{VERSION}"})
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        result = _parse(data)
        if result is None:
            log.debug("Geolocation failed for %s: %s", ip, data.get("message", "unknown"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
        log.debug("Geolocation request failed for %s: %s", ip, e)

    if len(_geo_cache) >= _CACHE_LIMIT:
        _geo_cache.clear()
    _geo_cache[ip] = result
    return result
