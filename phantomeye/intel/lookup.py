# =============================================================================
#   lookup.py — PhantomEye v1.2
#
#   IOC lookup engine.
#
#   FIXES v1.2:
#   - total_iocs and feeds_last_updated now come from the in-memory
#     _meta_cache in feeds.py — zero extra DB connections per lookup.
#   - Empty-value input now returns an explicit error dict instead of a
#     misleading "Clean" result.
#   - lookup_ioc() exception on DB metadata fetch is now logged at DEBUG.
# =============================================================================

import sqlite3

from phantomeye.core.config import DB_PATH
from phantomeye.core.database import is_allowlisted
from phantomeye.core.utils import is_valid_domain, is_valid_hash, is_valid_ip, is_whitelisted
from phantomeye.intel.feeds import feeds_loaded, get_ioc_cache, get_last_feed_time


def is_ioc_known(value: str, ioc_type: str) -> bool:
    """
    Fast O(1) check: is this value in the threat database?
    Uses the in-memory cache — no DB I/O.
    """
    value = value.strip().lower()
    cache = get_ioc_cache()
    if ioc_type not in cache:
        return False

    if value in cache[ioc_type]:
        return True

    # For domains: walk up subdomain hierarchy
    # e.g. m.evil.ru → check evil.ru (skip bare TLD)
    if ioc_type == "domain":
        parts = value.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in cache["domain"]:
                return True

    return False


def lookup_ioc(value: str, ioc_type: str = None) -> dict:
    """
    Full lookup: returns a result dict with match metadata.

    FIX: empty value returns error dict immediately.
    FIX: total_iocs / feeds_last_updated come from meta cache (no DB).

    Returns:
        {
            found               (bool),
            value               (str),
            type                (str),
            matches             (list[dict]),
            total_iocs          (int),
            feeds_last_updated  (str),
            zero_feeds_warning  (bool),
            error               (str | None),
        }
    """
    value = value.strip().lower()

    # Auto-strip full URLs to hostname
    if value.startswith("http"):
        from phantomeye.core.utils import extract_domain_from_url

        extracted = extract_domain_from_url(value)
        value = extracted if extracted else (value.replace("https://", "").replace("http://", "").split("/")[0])

    # FIX: reject empty input explicitly
    if not value:
        return {
            "found": False,
            "value": "",
            "type": "unknown",
            "matches": [],
            "total_iocs": feeds_loaded(),
            "feeds_last_updated": get_last_feed_time(),
            "zero_feeds_warning": feeds_loaded() == 0,
            "error": "Empty query — please enter an IP address, domain, or file hash.",
        }

    if ioc_type is None:
        if is_valid_ip(value):
            ioc_type = "ip"
        elif is_valid_domain(value):
            ioc_type = "domain"
        elif is_valid_hash(value):
            ioc_type = "file"
        else:
            return {
                "found": False,
                "value": value,
                "type": "unknown",
                "matches": [],
                "total_iocs": feeds_loaded(),
                "feeds_last_updated": get_last_feed_time(),
                "zero_feeds_warning": feeds_loaded() == 0,
                "error": "Invalid input — enter a valid IP address, domain name, or file hash.",
            }
    elif (
        (ioc_type == "ip" and not is_valid_ip(value))
        or (ioc_type == "domain" and not is_valid_domain(value))
        or (ioc_type == "file" and not is_valid_hash(value))
        or ioc_type not in ("ip", "domain", "file")
    ):
        return {
            "found": False,
            "value": value,
            "type": "unknown",
            "matches": [],
            "total_iocs": feeds_loaded(),
            "feeds_last_updated": get_last_feed_time(),
            "zero_feeds_warning": feeds_loaded() == 0,
            "error": f"Invalid {ioc_type} value: {value}",
        }

    total_iocs = feeds_loaded()
    allowlisted = is_allowlisted(value, ioc_type)
    result = {
        "found": False,
        "value": value,
        "type": ioc_type,
        "matches": [],
        "total_iocs": total_iocs,
        "feeds_last_updated": get_last_feed_time(),
        "zero_feeds_warning": total_iocs == 0,
        "allowlisted": allowlisted,
        "whitelisted": allowlisted or is_whitelisted(value, ioc_type),
        "error": None,
    }

    if not is_ioc_known(value, ioc_type):
        return result

    result["found"] = True

    # Fetch metadata from DB only on a confirmed hit.
    # Walk up the domain hierarchy so subdomain hits still report their sources.
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        candidates = [value]
        if ioc_type == "domain":
            parts = value.split(".")
            candidates += [".".join(parts[i:]) for i in range(1, len(parts) - 1)]

        for candidate in candidates:
            cur.execute(
                """
                SELECT s.source, i.threat_type, i.first_added, i.last_updated
                FROM iocs i
                JOIN ioc_sources s ON s.type = i.type AND s.value = i.value
                WHERE i.value = ? AND i.type = ?
                ORDER BY s.source
                """,
                (candidate, ioc_type),
            )
            rows = cur.fetchall()
            if not rows:
                continue
            for source, threat_type, first_added, last_updated in rows:
                match = {
                    "threat_type": threat_type or "malicious",
                    "source": source,
                    "first_added": first_added,
                    "last_updated": last_updated,
                }
                if candidate != value:
                    match["note"] = f"Subdomain of known malicious domain: {candidate}"
                result["matches"].append(match)
            if candidate != value:
                result["subdomain_match"] = candidate
            break
    except Exception as e:
        from phantomeye.core.logger import log

        log.debug("Could not fetch IOC metadata for %s: %s", value, e)
    finally:
        conn.close()

    # --- Geolocation enrichment for IPs ---
    if ioc_type == "ip":
        from phantomeye.intel.geolocation import geolocate_ip

        geo = geolocate_ip(value)
        if geo:
            result["geolocation"] = geo

    return result


def format_lookup_result(result: dict) -> str:
    """Format a lookup result dict as a human-readable string."""
    lines = []
    lines.append("=" * 55)
    lines.append("  PhantomEye Lookup Result")
    lines.append("=" * 55)

    if result.get("error"):
        lines.append(f"  ERROR: {result['error']}")
        lines.append("=" * 55)
        return "\n".join(lines)

    lines.append(f"  Query     : {result['value']}")
    lines.append(f"  Type      : {result['type'].upper()}")
    lines.append(f"  DB Size   : {result.get('total_iocs', 0):,} IOCs")
    lines.append(f"  Feeds     : {result.get('feeds_last_updated', 'Unknown')}")

    if result.get("zero_feeds_warning"):
        lines.append("")
        lines.append("  WARNING: No feeds loaded yet.")
        lines.append("  All results will show Clean until feeds are updated.")
        lines.append("  Click 'Update Feeds' in the Dashboard first.")

    lines.append("-" * 55)

    if result["found"]:
        if result.get("allowlisted"):
            lines.append("  VERDICT   : ALLOWLISTED — Suppressed from alerts")
            lines.append("  Note      : Still in threat feeds; remove from allowlist to alert again.")
        else:
            lines.append("  VERDICT   : MALICIOUS — FOUND IN THREAT DATABASE")
        lines.append("")
        for i, match in enumerate(result["matches"], 1):
            lines.append(f"  Match #{i}:")
            lines.append(f"    Threat type : {match.get('threat_type', 'Unknown').upper()}")
            lines.append(f"    Feed source : {match.get('source', 'Unknown')}")
            if "note" in match:
                lines.append(f"    Note        : {match['note']}")
            if "first_added" in match:
                lines.append(f"    First seen  : {match.get('first_added', '')}")
        lines.append("")
        lines.append("  ACTION: Block immediately if this is an active connection.")

        if result.get("geolocation"):
            geo = result["geolocation"]
            lines.append("")
            lines.append(f"  Location    : {geo['city']}, {geo['country']}")
            lines.append(f"  ISP         : {geo['isp']}")
            lines.append(f"  Org         : {geo['org']}")
            lines.append(f"  AS          : {geo['as_number']}")
    else:
        if result.get("allowlisted") or result.get("whitelisted") or is_whitelisted(result["value"], result["type"]):
            lines.append("  VERDICT   : WHITELISTED — Known safe")
        else:
            lines.append("  VERDICT   : CLEAN — Not found in any threat feed")
            lines.append("  Note: Absence from feeds does not guarantee safety.")
            lines.append("  New/unknown threats may not yet appear in feeds.")

    vt = result.get("virustotal")
    if vt:
        lines.append("")
        lines.append("  VirusTotal (optional external lookup):")
        if vt.get("error"):
            lines.append(f"    Unavailable : {vt['error']}")
        elif vt.get("found"):
            lines.append(
                f"    Engines     : {vt.get('malicious', 0)} malicious, {vt.get('suspicious', 0)} suspicious, "
                f"{vt.get('harmless', 0)} harmless, {vt.get('undetected', 0)} undetected"
            )
            if vt.get("last_analysis_date"):
                lines.append(f"    Last scan   : {vt['last_analysis_date']}")
            lines.append(f"    Link        : {vt.get('link', '')}")
        else:
            lines.append("    No report found for this indicator.")
        lines.append("    Note: this indicator was sent to virustotal.com.")

    lines.append("=" * 55)
    return "\n".join(lines)
