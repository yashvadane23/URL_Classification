import base64
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import dns.resolver
import httpx
from sqlalchemy.orm import Session

from app.core.redis_client import cache_manager
from app.core.security import decrypt_secret
from app.models.vendor import Vendor, VendorIntegration, VendorRequestLog


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _dnsbl_lookup(domain: str, zone: str, timeout: float = 2.0) -> tuple[bool, Optional[str], Optional[str]]:
    """Checks domain against a DNSBL zone (e.g. dbl.spamhaus.org or multi.surbl.org)."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    query = f"{domain.rstrip('.')}.{zone}"
    try:
        answers = resolver.resolve(query, "A")
        ips = [str(r) for r in answers]
        # Spamhaus returns 127.255.255.x on open-resolver block/rate-limit, NOT a listing
        if any(ip.startswith("127.255.255.") for ip in ips):
            return False, None, f"Resolver rate-limited or blocked by {zone} ({ips[0]})"
        return True, ", ".join(ips), None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return False, None, None
    except Exception as exc:
        return False, None, f"{type(exc).__name__}: {exc}"


def _quad9_dns_lookup(domain: str, timeout: float = 2.5) -> tuple[str, str, Optional[str]]:
    """Queries Quad9 protective DNS (9.9.9.9) directly over standard DNS."""
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["9.9.9.9", "149.112.112.112"]
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answers = resolver.resolve(domain, "A")
        ips = [str(r) for r in answers]
        if any(ip in ("0.0.0.0", "::") for ip in ips):
            return "Malicious", "Quad9 sinkholed domain (0.0.0.0)", None
        return "Clean", f"Resolved via Quad9 protective DNS ({len(ips)} A records)", None
    except dns.resolver.NXDOMAIN:
        return "Malicious", "Quad9 protective DNS blocked domain (NXDOMAIN)", None
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return "Unknown", "No A records returned by Quad9", None
    except Exception as exc:
        return "API Error", f"Quad9 DNS query failed: {type(exc).__name__}", str(exc)


def _doh_security_lookup(domain: str, doh_url: str, timeout: float = 2.5) -> tuple[str, str, Optional[str]]:
    """
    Queries Quad9 or Cloudflare Security DoH.
    If security resolver returns NXDOMAIN/0.0.0.0 while standard DNS resolves the domain,
    that indicates protective DNS threat blocking.
    """
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(
                doh_url,
                params={"name": domain, "type": "A"},
                headers={"Accept": "application/dns-json"},
            )
            if resp.status_code != 200:
                return "API Error", f"HTTP {resp.status_code}", f"HTTP {resp.status_code}"
            data = resp.json()
            status_code = data.get("Status")
            answers = data.get("Answer", [])
            ips = [a.get("data", "") for a in answers]
            if status_code == 3 or any(ip in ("0.0.0.0", "::") for ip in ips):
                return "Malicious", "Protective DNS resolver blocked domain (NXDOMAIN / sinkhole)", None
            if answers:
                return "Clean", f"Resolved normally via protective DNS ({len(answers)} records)", None
            return "Unknown", "No A records returned by protective DNS resolver", None
    except Exception as exc:
        return "API Error", f"DoH query failed: {type(exc).__name__}", str(exc)


def _query_single_vendor(
    vendor: Vendor,
    integration: VendorIntegration,
    url: str,
    domain: str,
    resolved_ip: Optional[str],
    domain_resolved_by_standard_dns: bool,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    timeout = float(integration.timeout_seconds or 4.5)
    api_key = decrypt_secret(integration.encrypted_api_key) if integration.encrypted_api_key else ""
    api_secret = decrypt_secret(integration.encrypted_api_secret) if integration.encrypted_api_secret else ""

    if not vendor.supports_url_reputation:
        return {
            "vendor_id": vendor.id,
            "vendor_slug": vendor.slug,
            "vendor_name": vendor.name,
            "vendor_category": vendor.vendor_category,
            "verdict": "Not Supported",
            "confidence": 0.0,
            "detection_details": "Vendor provides endpoint/network/cloud/OT/physical telemetry rather than public URL reputation API.",
            "response_time_ms": 0.0,
            "integration_status": "not_supported",
            "raw_excerpt": {},
            "error": None,
        }

    if not integration.is_enabled:
        return {
            "vendor_id": vendor.id,
            "vendor_slug": vendor.slug,
            "vendor_name": vendor.name,
            "vendor_category": vendor.vendor_category,
            "verdict": "Not Configured",
            "confidence": 0.0,
            "detection_details": "Integration is disabled.",
            "response_time_ms": 0.0,
            "integration_status": "disabled",
            "raw_excerpt": {},
            "error": None,
        }

    if vendor.integration_availability != "public_free" and not api_key:
        return {
            "vendor_id": vendor.id,
            "vendor_slug": vendor.slug,
            "vendor_name": vendor.name,
            "vendor_category": vendor.vendor_category,
            "verdict": "Not Configured",
            "confidence": 0.0,
            "detection_details": f"Requires {vendor.auth_requirements}. Configure credential in API Management.",
            "response_time_ms": 0.0,
            "integration_status": "unconfigured",
            "raw_excerpt": {},
            "error": None,
        }

    verdict = "Unknown"
    confidence = 0.0
    details = ""
    error_msg: Optional[str] = None
    raw_excerpt: Dict[str, Any] = {}
    status_code: Optional[int] = None

    try:
        with httpx.Client(timeout=timeout) as client:
            if vendor.slug == "urlhaus":
                headers = {"Auth-Key": api_key} if api_key else {}
                resp = client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=headers)
                status_code = resp.status_code
                if resp.status_code == 200:
                    data = resp.json()
                    qstatus = data.get("query_status")
                    if qstatus == "ok":
                        threat = data.get("threat", "malware_download")
                        verdict = "Malware"
                        confidence = 95.0
                        details = f"URLhaus active threat: {threat} (status: {data.get('url_status')})"
                        raw_excerpt = {"threat": threat, "tags": data.get("tags", [])}
                    elif qstatus == "no_results":
                        verdict = "Unknown"
                        confidence = 20.0
                        details = "URL not listed in URLhaus malware database (absence is not proof of safety)"
                    else:
                        verdict = "Unknown"
                        details = f"URLhaus query status: {qstatus}"
                elif resp.status_code == 401:
                    verdict = "Not Configured"
                    details = "URLhaus API now requires a free Auth-Key from abuse.ch"
                    error_msg = "HTTP 401 Auth-Key required"
                else:
                    verdict = "API Error"
                    error_msg = f"HTTP {resp.status_code}"
                    details = error_msg

            elif vendor.slug == "virustotal":
                url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
                resp = client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": api_key},
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    attrs = resp.json().get("data", {}).get("attributes", {})
                    stats = attrs.get("last_analysis_stats", {})
                    mal = int(stats.get("malicious", 0))
                    susp = int(stats.get("suspicious", 0))
                    harmless = int(stats.get("harmless", 0))
                    if mal >= 2:
                        verdict = "Malicious"
                        confidence = min(98.0, 65.0 + mal * 5.0)
                    elif mal == 1 or susp >= 2:
                        verdict = "Suspicious"
                        confidence = 65.0
                    elif harmless >= 10:
                        verdict = "Clean"
                        confidence = 85.0
                    else:
                        verdict = "Unknown"
                        confidence = 25.0
                    details = f"VT engines: {mal} malicious, {susp} suspicious, {harmless} harmless"
                    raw_excerpt = stats
                elif resp.status_code == 404:
                    verdict = "Unknown"
                    details = "URL has no prior VirusTotal analysis report"
                elif resp.status_code == 429:
                    verdict = "Rate Limited"
                    error_msg = "VirusTotal quota exceeded"
                    details = error_msg
                else:
                    verdict = "API Error"
                    error_msg = f"HTTP {resp.status_code}"
                    details = error_msg

            elif vendor.slug == "google-safe-browsing":
                payload = {
                    "client": {"clientId": "aegisurl", "clientVersion": "1.0.0"},
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}],
                    },
                }
                resp = client.post(
                    f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
                    json=payload,
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    matches = resp.json().get("matches", [])
                    if matches:
                        ttype = matches[0].get("threatType", "MALWARE")
                        verdict = "Phishing" if ttype == "SOCIAL_ENGINEERING" else "Malware"
                        confidence = 96.0
                        details = f"Google Safe Browsing match: {ttype}"
                        raw_excerpt = {"matches": matches}
                    else:
                        verdict = "Clean"
                        confidence = 80.0
                        details = "No Google Safe Browsing threat matches found"
                elif resp.status_code == 429:
                    verdict = "Rate Limited"
                    error_msg = "Safe Browsing rate limit"
                    details = error_msg
                else:
                    verdict = "API Error"
                    error_msg = f"HTTP {resp.status_code}"
                    details = error_msg

            elif vendor.slug == "alienvault-otx":
                resp = client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
                    headers={"X-OTX-API-KEY": api_key},
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    data = resp.json()
                    pulse_count = int(data.get("pulse_info", {}).get("count", 0))
                    if pulse_count >= 3:
                        verdict = "Malicious"
                        confidence = 82.0
                    elif pulse_count >= 1:
                        verdict = "Suspicious"
                        confidence = 60.0
                    else:
                        verdict = "Unknown"
                        confidence = 25.0
                    details = f"AlienVault OTX threat pulses: {pulse_count}"
                    raw_excerpt = {"pulse_count": pulse_count}
                else:
                    verdict = "API Error"
                    error_msg = f"HTTP {resp.status_code}"
                    details = error_msg

            elif vendor.slug == "abuseipdb":
                if not resolved_ip:
                    verdict = "Unknown"
                    details = "No resolved IP available for AbuseIPDB check"
                else:
                    resp = client.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": resolved_ip, "maxAgeInDays": 90},
                        headers={"Key": api_key, "Accept": "application/json"},
                    )
                    status_code = resp.status_code
                    if resp.status_code == 200:
                        d = resp.json().get("data", {})
                        score = int(d.get("abuseConfidenceScore", 0))
                        if score >= 60:
                            verdict = "Malicious"
                            confidence = float(score)
                        elif score >= 20:
                            verdict = "Suspicious"
                            confidence = float(score)
                        else:
                            verdict = "Clean"
                            confidence = 75.0
                        details = f"AbuseIPDB score {score}% ({d.get('totalReports', 0)} reports)"
                        raw_excerpt = {"abuseConfidenceScore": score, "totalReports": d.get("totalReports", 0)}
                    elif resp.status_code == 429:
                        verdict = "Rate Limited"
                        error_msg = "AbuseIPDB rate limit"
                        details = error_msg
                    else:
                        verdict = "API Error"
                        error_msg = f"HTTP {resp.status_code}"
                        details = error_msg

            elif vendor.slug == "greynoise":
                if not resolved_ip:
                    verdict = "Unknown"
                    details = "No resolved IP available for GreyNoise check"
                else:
                    resp = client.get(
                        f"https://api.greynoise.io/v3/community/{resolved_ip}",
                        headers={"key": api_key},
                    )
                    status_code = resp.status_code
                    if resp.status_code == 200:
                        d = resp.json()
                        cls = d.get("classification", "unknown")
                        if cls == "malicious":
                            verdict = "Malicious"
                            confidence = 85.0
                        elif d.get("riot"):
                            verdict = "Clean"
                            confidence = 85.0
                        else:
                            verdict = "Unknown"
                            confidence = 30.0
                        details = f"GreyNoise classification: {cls} ({d.get('name', 'n/a')})"
                        raw_excerpt = d
                    elif resp.status_code == 404:
                        verdict = "Unknown"
                        details = "IP not observed in GreyNoise internet scanner dataset"
                    else:
                        verdict = "API Error"
                        error_msg = f"HTTP {resp.status_code}"
                        details = error_msg

            elif vendor.slug == "ipqualityscore":
                from urllib.parse import quote
                resp = client.get(f"https://www.ipqualityscore.com/api/json/url/{api_key}/{quote(url, safe='')}")
                status_code = resp.status_code
                if resp.status_code == 200:
                    d = resp.json()
                    if d.get("phishing"):
                        verdict = "Phishing"
                        confidence = 90.0
                    elif d.get("malware"):
                        verdict = "Malware"
                        confidence = 90.0
                    elif d.get("suspicious") or int(d.get("risk_score", 0)) >= 75:
                        verdict = "Suspicious"
                        confidence = 75.0
                    elif d.get("unsafe") is False:
                        verdict = "Clean"
                        confidence = 80.0
                    details = f"IPQS risk score: {d.get('risk_score', 0)}, category: {d.get('category', 'n/a')}"
                    raw_excerpt = {"risk_score": d.get("risk_score"), "phishing": d.get("phishing"), "malware": d.get("malware")}
                else:
                    verdict = "API Error"
                    error_msg = f"HTTP {resp.status_code}"
                    details = error_msg

            elif vendor.slug == "ibm-x-force-exchange":
                from urllib.parse import quote
                resp = client.get(
                    f"https://api.xforce.ibmcloud.com/url/{quote(url, safe='')}",
                    auth=(api_key, api_secret),
                )
                status_code = resp.status_code
                if resp.status_code == 200:
                    res = resp.json().get("result", {})
                    score = float(res.get("score", 1.0))
                    if score >= 7.0:
                        verdict = "Malicious"
                        confidence = 85.0
                    elif score >= 4.0:
                        verdict = "Suspicious"
                        confidence = 65.0
                    else:
                        verdict = "Clean"
                        confidence = 75.0
                    details = f"X-Force score {score}/10, cats: {list(res.get('cats', {}).keys())}"
                    raw_excerpt = {"score": score, "cats": res.get("cats", {})}
                elif resp.status_code == 404:
                    verdict = "Unknown"
                    details = "URL not indexed in IBM X-Force"
                else:
                    verdict = "API Error"
                    error_msg = f"HTTP {resp.status_code}"
                    details = error_msg

            elif vendor.slug == "spamhaus":
                listed, ans, err = _dnsbl_lookup(domain, "dbl.spamhaus.org")
                if err:
                    verdict = "Rate Limited" if "rate-limited" in err.lower() else "API Error"
                    error_msg = err
                    details = err
                elif listed:
                    verdict = "Malicious" if "127.0.1.2" in (ans or "") or "127.0.1.4" in (ans or "") or "127.0.1.5" in (ans or "") else "Spam"
                    confidence = 92.0
                    details = f"Spamhaus DBL listed ({ans})"
                    raw_excerpt = {"dbl_response": ans}
                else:
                    verdict = "Unknown"
                    confidence = 30.0
                    details = "Not listed on Spamhaus DBL"

            elif vendor.slug == "surbl":
                listed, ans, err = _dnsbl_lookup(domain, "multi.surbl.org")
                if err:
                    verdict = "API Error"
                    error_msg = err
                    details = err
                elif listed:
                    verdict = "Malicious"
                    confidence = 88.0
                    details = f"SURBL listed ({ans})"
                    raw_excerpt = {"surbl_response": ans}
                else:
                    verdict = "Unknown"
                    confidence = 30.0
                    details = "Not listed on SURBL"

            elif vendor.slug == "quad9":
                if not domain_resolved_by_standard_dns:
                    verdict = "Unknown"
                    details = "Standard DNS failed or offline; skipping protective DNS comparison"
                else:
                    v, det, err = _quad9_dns_lookup(domain, timeout=min(timeout, 2.5))
                    verdict = v
                    confidence = 82.0 if v in ("Malicious", "Clean") else 20.0
                    details = det
                    error_msg = err

            elif vendor.slug == "cloudflare-radar":
                if not domain_resolved_by_standard_dns:
                    verdict = "Unknown"
                    details = "Standard DNS failed or offline; skipping Cloudflare security DNS comparison"
                else:
                    v, det, err = _doh_security_lookup(domain, "https://security.cloudflare-dns.com/dns-query")
                    verdict = v
                    confidence = 82.0 if v in ("Malicious", "Clean") else 20.0
                    details = det
                    error_msg = err

            elif vendor.slug == "google-public-dns":
                v, det, err = _doh_security_lookup(domain, "https://dns.google/resolve")
                if v == "API Error":
                    verdict = "API Error"
                    details = det
                elif v == "Malicious":
                    verdict = "Unknown"
                    details = "Domain returned NXDOMAIN in Google Public DNS"
                elif v == "Clean":
                    verdict = "Clean"
                    confidence = 65.0
                    details = f"DNS verification: {det}"
                else:
                    verdict = "Unknown"
                    confidence = 30.0
                    details = f"DNS verification: {det}"
                error_msg = err

            elif vendor.slug == "ipinfo":
                if not resolved_ip:
                    verdict = "Unknown"
                    details = "No public IP available for IPinfo enrichment"
                else:
                    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
                    resp = client.get(f"https://ipinfo.io/{resolved_ip}/json", headers=headers)
                    status_code = resp.status_code
                    if resp.status_code == 200:
                        d = resp.json()
                        verdict = "Unknown"
                        confidence = 40.0
                        details = f"ASN/Host: {d.get('org', 'unknown')} ({d.get('country', 'n/a')})"
                        raw_excerpt = d
                    else:
                        verdict = "API Error"
                        error_msg = f"HTTP {resp.status_code}"
                        details = error_msg

            else:
                # Other configured enterprise API providers
                verdict = "Unknown"
                confidence = 0.0
                details = f"Connector ready with stored credential; live query adapter awaiting enterprise endpoint binding for {vendor.name}."
                raw_excerpt = {"configured": True}

    except Exception as exc:
        verdict = "API Error"
        error_msg = f"{type(exc).__name__}: {str(exc)[:180]}"
        details = error_msg

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    integ_status = "healthy"
    if verdict == "API Error":
        integ_status = "error"
    elif verdict == "Rate Limited":
        integ_status = "rate_limited"
    elif verdict == "Not Configured":
        integ_status = "unconfigured"

    return {
        "vendor_id": vendor.id,
        "vendor_slug": vendor.slug,
        "vendor_name": vendor.name,
        "vendor_category": vendor.vendor_category,
        "verdict": verdict,
        "confidence": confidence,
        "detection_details": details,
        "response_time_ms": elapsed_ms,
        "integration_status": integ_status,
        "raw_excerpt": raw_excerpt,
        "error": error_msg,
        "status_code": status_code,
    }


def _query_vendor_snapshot(
    snap: Dict[str, Any],
    url: str,
    domain: str,
    resolved_ip: Optional[str],
    domain_resolved_by_standard_dns: bool,
) -> Dict[str, Any]:
    """Thread-safe wrapper executing a vendor query from an immutable snapshot dict."""
    class _V:
        pass
    v_obj = _V()
    v_obj.id = snap["id"]
    v_obj.slug = snap["slug"]
    v_obj.name = snap["name"]
    v_obj.vendor_category = snap["vendor_category"]
    v_obj.supports_url_reputation = snap["supports_url_reputation"]
    v_obj.integration_availability = snap["integration_availability"]
    v_obj.auth_requirements = snap["auth_requirements"]

    i_obj = _V()
    i_obj.is_enabled = snap["is_enabled"]
    i_obj.is_configured = snap["is_configured"]
    i_obj.encrypted_api_key = snap["encrypted_api_key"]
    i_obj.encrypted_api_secret = snap["encrypted_api_secret"]
    i_obj.timeout_seconds = snap["timeout_seconds"]

    # Enforce per-vendor rate limit window
    rl_limit = int(snap.get("rate_limit_per_min") or 60)
    if cache_manager.incr_window(f"vrl:{v_obj.slug}", 60) > rl_limit:
        return {
            "vendor_id": v_obj.id,
            "vendor_slug": v_obj.slug,
            "vendor_name": v_obj.name,
            "vendor_category": v_obj.vendor_category,
            "verdict": "Rate Limited",
            "confidence": 0.0,
            "detection_details": f"Local rate limit reached ({rl_limit} req/min)",
            "response_time_ms": 0.0,
            "integration_status": "rate_limited",
            "raw_excerpt": {},
            "error": "Rate limit exceeded",
            "status_code": 429,
        }

    return _query_single_vendor(v_obj, i_obj, url, domain, resolved_ip, domain_resolved_by_standard_dns)


def evaluate_vendors_for_url(
    db: Session,
    url: str,
    domain: str,
    resolved_ip: Optional[str],
    domain_resolved_by_standard_dns: bool,
    run_live_checks: bool = True,
) -> List[Dict[str, Any]]:
    """
    Evaluates URL-capable vendors concurrently (with rate limiting), and keeps
    unconfigured/disabled/non-URL vendors honestly classified.
    Updates VendorIntegration metrics and VendorRequestLog in DB on the main thread.
    """
    vendors = db.query(Vendor).order_by(Vendor.vendor_group.asc(), Vendor.id.asc()).all()
    integrations = {vi.vendor_id: vi for vi in db.query(VendorIntegration).all()}
    results: List[Dict[str, Any]] = []
    live_tasks: List[tuple[Vendor, VendorIntegration, Dict[str, Any]]] = []

    for vendor in vendors:
        integ = integrations.get(vendor.id)
        if not integ:
            continue

        if run_live_checks and vendor.supports_url_reputation and integ.is_enabled and integ.is_configured:
            snap = {
                "id": vendor.id,
                "slug": vendor.slug,
                "name": vendor.name,
                "vendor_category": vendor.vendor_category,
                "supports_url_reputation": vendor.supports_url_reputation,
                "integration_availability": vendor.integration_availability,
                "auth_requirements": vendor.auth_requirements,
                "is_enabled": integ.is_enabled,
                "is_configured": integ.is_configured,
                "encrypted_api_key": integ.encrypted_api_key,
                "encrypted_api_secret": integ.encrypted_api_secret,
                "timeout_seconds": integ.timeout_seconds,
                "rate_limit_per_min": integ.rate_limit_per_min,
            }
            live_tasks.append((vendor, integ, snap))
        elif vendor.supports_url_reputation:
            reason = (
                f"Requires {vendor.auth_requirements} in API Management."
                if vendor.integration_availability != "public_free"
                else "Integration disabled by administrator."
            )
            results.append({
                "vendor_id": vendor.id,
                "vendor_slug": vendor.slug,
                "vendor_name": vendor.name,
                "vendor_category": vendor.vendor_category,
                "verdict": "Not Configured",
                "confidence": 0.0,
                "detection_details": reason,
                "response_time_ms": 0.0,
                "integration_status": "unconfigured" if not integ.is_configured else "disabled",
                "raw_excerpt": {},
                "error": None,
            })

    if live_tasks:
        with ThreadPoolExecutor(max_workers=min(8, len(live_tasks))) as pool:
            future_map = {
                pool.submit(_query_vendor_snapshot, snap, url, domain, resolved_ip, domain_resolved_by_standard_dns): (vendor, integ)
                for vendor, integ, snap in live_tasks
            }
            for fut in as_completed(future_map):
                vendor, integ = future_map[fut]
                res = fut.result()
                integ.total_requests += 1
                if res["verdict"] in ("API Error", "Rate Limited"):
                    integ.failed_requests += 1
                    integ.last_error = res.get("error")
                    integ.connection_health = "degraded" if res["verdict"] == "Rate Limited" else "error"
                else:
                    integ.successful_requests += 1
                    integ.last_successful_check = _now()
                    integ.last_error = None
                    integ.connection_health = "healthy"
                prev_avg = integ.avg_response_time_ms or res["response_time_ms"]
                integ.avg_response_time_ms = round((prev_avg * 0.7) + (res["response_time_ms"] * 0.3), 2)

                db.add(
                    VendorRequestLog(
                        vendor_id=vendor.id,
                        target=url[:500],
                        status_code=res.get("status_code"),
                        verdict=res["verdict"],
                        response_time_ms=res["response_time_ms"],
                        error_message=res.get("error"),
                    )
                )
                results.append(res)

    results.sort(key=lambda r: r["vendor_id"])
    return results


def test_vendor_connection(db: Session, vendor: Vendor, integration: VendorIntegration) -> Dict[str, Any]:
    res = _query_single_vendor(
        vendor,
        integration,
        url="https://example.com/",
        domain="example.com",
        resolved_ip="93.184.216.34",
        domain_resolved_by_standard_dns=True,
    )
    if res["verdict"] in ("API Error", "Rate Limited"):
        integration.connection_health = "error"
        integration.last_error = res.get("error")
        integration.failed_requests += 1
    elif res["verdict"] == "Not Supported":
        integration.connection_health = "not_supported"
    elif res["verdict"] == "Not Configured":
        integration.connection_health = "unconfigured"
    else:
        integration.connection_health = "healthy"
        integration.last_successful_check = _now()
        integration.last_error = None
        integration.successful_requests += 1
    integration.total_requests += 1
    integration.avg_response_time_ms = res["response_time_ms"]
    db.commit()
    return res
