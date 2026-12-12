from typing import Any, Dict, List, Optional
from app.services.url_processor import ParsedURLInfo


def calculate_risk_score(
    url_info: ParsedURLInfo,
    vendor_results: List[Dict[str, Any]],
    threat_hits: List[Dict[str, Any]],
    classification_data: Dict[str, Any],
    dns_data: Dict[str, Any],
    ssl_data: Dict[str, Any],
    network_data: Dict[str, Any],
    domain_age_days: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Deterministic, deduplicated 0-100 risk scoring engine.
    - Deduplicates repeated indicators from the same evidence family so identical signals
      never inflate risk scores arbitrarily.
    - Never counts unavailable/unconfigured/error vendors as Clean.
    - Distinguishes Safe (verified baseline / clean vendors without risk signals),
      Unknown (insufficient verification), Suspicious, and Malicious.
    """
    evidence_buckets: Dict[str, tuple[float, str]] = {}

    def register_signal(family_key: str, points: float, reason: str) -> None:
        existing = evidence_buckets.get(family_key)
        if not existing or points > existing[0]:
            evidence_buckets[family_key] = (points, reason)

    # 1. Threat Intelligence Feeds (deduplicated per threat_type)
    for hit in threat_hits:
        ttype = hit.get("threat_type", "malware").lower()
        src = hit.get("source", "Threat Feed")
        pts = 55.0 if ttype in ("phishing", "malware", "ransomware", "c2", "botnet") else 38.0
        register_signal(f"threat_feed:{ttype}", pts, f"Active {ttype} IOC match in {src}")

    # 2. Vendor Verdicts (independent evidence count, deduplicated by verdict tier)
    malicious_vendors = [v for v in vendor_results if v["verdict"] in ("Malicious", "Phishing", "Malware")]
    suspicious_vendors = [v for v in vendor_results if v["verdict"] in ("Suspicious", "Spam")]
    clean_vendors = [v for v in vendor_results if v["verdict"] == "Clean"]
    checked_vendors = [
        v for v in vendor_results
        if v["verdict"] not in ("Not Configured", "Not Supported", "API Error", "Rate Limited")
    ]
    unavailable_vendors = [
        v for v in vendor_results
        if v["verdict"] in ("Not Configured", "Not Supported", "API Error", "Rate Limited")
    ]

    if malicious_vendors:
        names = ", ".join(v["vendor_name"] for v in malicious_vendors[:4])
        pts = min(65.0, 42.0 + (len(malicious_vendors) - 1) * 10.0)
        register_signal("vendors:malicious", pts, f"{len(malicious_vendors)} security vendor(s) flagged URL as malicious/phishing ({names})")

    if suspicious_vendors:
        names = ", ".join(v["vendor_name"] for v in suspicious_vendors[:4])
        pts = min(32.0, 18.0 + (len(suspicious_vendors) - 1) * 6.0)
        register_signal("vendors:suspicious", pts, f"{len(suspicious_vendors)} vendor(s) flagged URL as suspicious ({names})")

    # 3. Structural & Phishing/Brand Signals
    if url_info.typosquat_target:
        register_signal("struct:typosquat", 36.0, f"Domain closely resembles protected brand {url_info.typosquat_target}")
    if url_info.is_homograph:
        register_signal("struct:homograph", 32.0, "Internationalized homograph / punycode indicators detected")
    if url_info.is_ip_host:
        register_signal("struct:ip_host", 22.0, "URL uses raw IP address instead of registered domain")
    if url_info.tld_reputation == "high_risk":
        register_signal("struct:high_risk_tld", 14.0, f"High-abuse top-level domain (.{url_info.tld})")
    if url_info.is_shortened_url:
        register_signal("struct:shortener", 16.0, f"URL shortener obscures final destination ({url_info.domain_name})")
    if url_info.suspicious_params:
        register_signal("struct:params", 14.0, f"Suspicious redirect/credential parameters: {', '.join(url_info.suspicious_params)}")
    if url_info.subdomain_depth >= 3:
        register_signal("struct:subdomains", 10.0, f"Excessive subdomain nesting ({url_info.subdomain_depth} levels)")

    # 4. SSL / Transport / DNS / Redirect Findings
    if url_info.scheme == "http":
        register_signal("transport:http", 12.0, "Cleartext HTTP protocol without TLS encryption")
    elif ssl_data and ssl_data.get("has_https") and not ssl_data.get("is_valid") and ssl_data.get("error_message"):
        register_signal("ssl:invalid", 18.0, f"TLS certificate validation issue: {ssl_data.get('error_message')}")

    if network_data.get("ssrf_blocked"):
        register_signal("security:ssrf", 45.0, f"URL resolved to restricted/internal network ({network_data.get('fetch_error')})")

    if network_data.get("has_password_form") and (url_info.scheme == "http" or url_info.typosquat_target):
        register_signal("phishing:password_form", 28.0, "Credential input form detected on insecure or lookalike domain")

    hops = len(network_data.get("redirect_chain", []))
    if hops >= 3:
        register_signal("network:redirects", 14.0, f"Multi-hop redirect chain ({hops} hops)")

    if domain_age_days is not None and domain_age_days < 30:
        register_signal("domain:new_age", 20.0, f"Newly registered domain ({domain_age_days} days old)")

    # 5. Primary Classification Risk Weight (only add non-redundant portion for restricted/threat categories)
    primary_cat = classification_data["primary"]
    if primary_cat["is_restricted"] and not malicious_vendors and not threat_hits:
        register_signal("cat:restricted", min(30.0, primary_cat["risk_weight"] * 0.75), f"Classified under restricted category: {primary_cat['category_name']}")

    raw_score = sum(val for val, _ in evidence_buckets.values())
    risk_score = round(min(100.0, max(0.0, raw_score)), 2)

    if risk_score >= 80.0:
        risk_level = "Critical Risk"
    elif risk_score >= 50.0:
        risk_level = "High Risk"
    elif risk_score >= 20.0:
        risk_level = "Moderate Risk"
    else:
        risk_level = "Low Risk"

    # Determine simplified verdict status honestly
    is_verified_baseline = classification_data.get("is_verified_baseline", False)
    if malicious_vendors or threat_hits or risk_score >= 55.0:
        verdict_status = "malicious"
    elif suspicious_vendors or risk_score >= 20.0 or network_data.get("ssrf_blocked"):
        verdict_status = "suspicious"
    elif (is_verified_baseline or len(clean_vendors) >= 2) and risk_score < 20.0:
        verdict_status = "safe"
    else:
        verdict_status = "unknown"

    # Completeness & Confidence
    checks_possible = 6
    checks_completed = 1  # URL structural analysis always runs
    if dns_data.get("resolved_ips") or dns_data.get("records"):
        checks_completed += 1
    if ssl_data and (ssl_data.get("has_https") or ssl_data.get("error_message")):
        checks_completed += 1
    if network_data.get("http_status") is not None or network_data.get("ssrf_blocked"):
        checks_completed += 1
    if checked_vendors:
        checks_completed += 1
    if domain_age_days is not None:
        checks_completed += 1

    completeness = round((checks_completed / checks_possible) * 100.0, 2)

    if checked_vendors:
        agree_count = max(len(malicious_vendors), len(suspicious_vendors), len(clean_vendors), 1)
        vendor_agreement = round((agree_count / len(checked_vendors)) * 100.0, 2)
    else:
        vendor_agreement = 0.0

    independent_sources = len(evidence_buckets) + len(checked_vendors) + (1 if is_verified_baseline else 0)
    confidence = round(min(98.0, 25.0 + completeness * 0.45 + min(30.0, independent_sources * 5.0)), 2)

    risk_reasons = [reason for _, (_, reason) in sorted(evidence_buckets.items(), key=lambda x: x[1][0], reverse=True)]
    if not risk_reasons:
        if verdict_status == "safe":
            risk_reasons.append("Verified domain baseline and clean security checks with zero active threat indicators")
        else:
            risk_reasons.append("No malicious indicators observed, but insufficient verified telemetry to mark URL safe")

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "verdict_status": verdict_status,
        "confidence_score": confidence,
        "analysis_completeness": completeness,
        "risk_reasons": risk_reasons,
        "vendor_summary": {
            "total_vendors_evaluated": len(vendor_results),
            "total_vendors_checked": len(checked_vendors),
            "total_malicious": len(malicious_vendors),
            "total_suspicious": len(suspicious_vendors),
            "total_clean": len(clean_vendors),
            "total_unavailable": len(unavailable_vendors),
            "vendor_agreement_pct": vendor_agreement,
            "independent_evidence_sources": independent_sources,
            "analysis_completeness_pct": completeness,
        },
    }
