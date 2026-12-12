import re
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models.classification import CategoryDefinition, CategoryRule
from app.services.url_processor import ParsedURLInfo

# Trusted well-known domains mapped to their primary category ID & baseline safety verification
VERIFIED_DOMAIN_BASELINE: Dict[str, int] = {
    "google.com": 148,
    "duckduckgo.com": 148,
    "bing.com": 148,
    "github.com": 107,
    "gitlab.com": 107,
    "python.org": 110,
    "mozilla.org": 110,
    "apache.org": 110,
    "microsoft.com": 97,
    "apple.com": 97,
    "cloudflare.com": 109,
    "virustotal.com": 109,
    "cisa.gov": 85,
    "nist.gov": 85,
    "usa.gov": 85,
    "wikipedia.org": 144,
    "mit.edu": 81,
    "stanford.edu": 81,
    "harvard.edu": 81,
    "coursera.org": 80,
    "bbc.com": 111,
    "reuters.com": 111,
    "nytimes.com": 111,
    "youtube.com": 113,
    "spotify.com": 114,
    "amazon.com": 65,
    "paypal.com": 69,
    "stripe.com": 70,
    "linkedin.com": 55,
    "reddit.com": 58,
    "who.int": 92,
    "nih.gov": 92,
    "mayoclinic.org": 91,
    "airbnb.com": 134,
    "booking.com": 134,
    "iana.org": 104,
    "example.com": 97,
}


def classify_url_multi_evidence(
    db: Session,
    url_info: ParsedURLInfo,
    network_data: Dict[str, Any],
    threat_hits: List[Dict[str, Any]],
    vendor_verdicts: List[Dict[str, Any]],
    domain_age_days: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Classifies a URL across the 150-category taxonomy using multiple evidence sources:
    - Threat intel feeds & vendor verdicts
    - URL structure & domain characteristics
    - DNS / SSL / redirect findings
    - Authorized safe page metadata (<title>, <meta description>, login forms)
    - Custom category rules stored in DB
    - Verified domain baseline (never marks an unknown URL safe just because no threat was found)
    """
    categories = {c.id: c for c in db.query(CategoryDefinition).filter(CategoryDefinition.is_active.is_(True)).all()}
    custom_rules = db.query(CategoryRule).filter(CategoryRule.is_active.is_(True)).all()

    scores: Dict[int, float] = {}
    evidence_map: Dict[int, List[Dict[str, Any]]] = {}

    def add_evidence(cat_id: int, ev_type: str, source: str, signal: str, weight: float) -> None:
        if cat_id not in categories:
            return
        scores[cat_id] = min(99.0, scores.get(cat_id, 0.0) + weight)
        evidence_map.setdefault(cat_id, []).append({
            "evidence_type": ev_type,
            "source": source,
            "signal": signal,
            "weight": weight,
        })

    norm_lower = url_info.normalized_url.lower()
    host_lower = url_info.ascii_hostname.lower()
    title = (network_data.get("page_title") or "").lower()
    desc = (network_data.get("page_description") or "").lower()
    body_excerpt = (network_data.get("body_excerpt") or "").lower()
    meta_text = f"{title} {desc}".strip()

    # 1. Threat Intelligence Feed Hits
    for hit in threat_hits:
        ttype = hit.get("threat_type", "").lower()
        src = hit.get("source", "Threat Intelligence Feed")
        if "phish" in ttype:
            add_evidence(1, "threat_feed", src, f"Matched active phishing IOC ({hit.get('indicator')})", 55.0)
        elif "ransom" in ttype:
            add_evidence(5, "threat_feed", src, f"Matched ransomware IOC ({hit.get('indicator')})", 60.0)
        elif "c2" in ttype or "botnet" in ttype:
            add_evidence(10, "threat_feed", src, f"Matched C2/botnet IOC ({hit.get('indicator')})", 60.0)
        elif "malware" in ttype:
            add_evidence(4, "threat_feed", src, f"Matched malware IOC ({hit.get('indicator')})", 58.0)
        elif "adult" in ttype:
            add_evidence(41, "threat_feed", src, f"Matched adult content indicator ({hit.get('indicator')})", 45.0)
        elif "scam" in ttype or "fraud" in ttype:
            add_evidence(21, "threat_feed", src, f"Matched scam/fraud IOC ({hit.get('indicator')})", 50.0)

    # 2. Vendor Verdicts
    for vr in vendor_verdicts:
        verdict = vr.get("verdict", "")
        vname = vr.get("vendor_name", "Security Vendor")
        if verdict == "Phishing":
            add_evidence(1, "vendor", vname, f"{vname} flagged URL as Phishing", 40.0)
        elif verdict == "Malware":
            add_evidence(4, "vendor", vname, f"{vname} flagged URL as Malware", 42.0)
        elif verdict == "Malicious":
            add_evidence(4, "vendor", vname, f"{vname} flagged URL as Malicious", 38.0)
        elif verdict == "Suspicious":
            add_evidence(40, "vendor", vname, f"{vname} flagged URL as Suspicious", 25.0)

    # 3. Structural & Domain Characteristics
    if url_info.typosquat_target:
        add_evidence(34, "domain_reputation", "Typosquatting Detector", f"Domain resembles {url_info.typosquat_target}", 52.0)
        add_evidence(35, "domain_reputation", "Brand Impersonation Detector", f"Potential brand impersonation of {url_info.typosquat_target}", 40.0)
    if url_info.is_homograph:
        add_evidence(36, "url_structure", "IDNA Homograph Analyzer", "; ".join(url_info.homograph_reasons), 48.0)
    if url_info.is_shortened_url:
        add_evidence(37, "url_structure", "URL Shortener Registry", f"Shortened URL service ({url_info.domain_name})", 65.0)
    if url_info.suspicious_params:
        add_evidence(38, "url_structure", "Query Parameter Analyzer", f"Suspicious redirect/auth parameters: {', '.join(url_info.suspicious_params)}", 32.0)
    if len(network_data.get("redirect_chain", [])) >= 3:
        add_evidence(13, "redirect", "Redirect Chain Inspector", f"Multi-hop redirect chain ({len(network_data['redirect_chain'])} hops)", 26.0)

    # 4. Page Metadata & Content Signals (only when safely fetched)
    if network_data.get("has_password_form") and (url_info.typosquat_target or url_info.scheme == "http" or (domain_age_days is not None and domain_age_days < 30)):
        add_evidence(39, "metadata", "HTML Form Inspector", "Password/login form hosted on unverified, insecure, or lookalike domain", 44.0)
    if "coinhive" in body_excerpt or "cryptonight" in body_excerpt or "wasm-miner" in body_excerpt:
        add_evidence(18, "metadata", "Content Signal Inspector", "Browser cryptocurrency miner signature found in HTML excerpt", 55.0)

    # 5. Verified Domain Baseline
    is_verified_baseline = False
    if url_info.domain_name in VERIFIED_DOMAIN_BASELINE and not url_info.typosquat_target and not threat_hits:
        base_cat_id = VERIFIED_DOMAIN_BASELINE[url_info.domain_name]
        add_evidence(base_cat_id, "domain_reputation", "Verified Domain Registry", f"Verified authoritative domain ({url_info.domain_name})", 75.0)
        is_verified_baseline = True
    elif url_info.tld == "gov" or url_info.tld.endswith(".gov") or url_info.domain_name.endswith(".gov.uk") or url_info.domain_name.endswith(".gov.in"):
        add_evidence(85, "domain_reputation", "TLD Registry", f"Official government TLD (.{url_info.tld})", 68.0)
        is_verified_baseline = True
    elif url_info.tld == "edu" or url_info.domain_name.endswith(".ac.uk"):
        add_evidence(81, "domain_reputation", "TLD Registry", f"Accredited educational TLD (.{url_info.tld})", 65.0)
        is_verified_baseline = True

    # 6. Custom Category Rules (Database)
    for rule in custom_rules:
        pat = rule.pattern.lower()
        matched = False
        if rule.match_field == "domain" and pat in url_info.domain_name.lower():
            matched = True
        elif rule.match_field == "url" and pat in norm_lower:
            matched = True
        elif rule.match_field == "tld" and url_info.tld.lower() == pat.lstrip("."):
            matched = True
        elif rule.match_field == "metadata" and meta_text and pat in meta_text:
            matched = True
        elif rule.match_field == "regex":
            try:
                if re.search(rule.pattern, url_info.normalized_url, re.IGNORECASE):
                    matched = True
            except re.error:
                pass
        if matched:
            add_evidence(rule.category_id, "custom_rule", f"Rule: {rule.rule_name}", f"Matched pattern '{rule.pattern}' on {rule.match_field}", rule.confidence_boost)

    # 7. Taxonomy Keyword Matching across URL & safely fetched metadata (NOT inferring page content from URL alone for safe claims)
    for cat_id, cat in categories.items():
        if cat_id == 150:
            continue
        for kw in cat.keywords:
            kw_l = kw.lower()
            if kw_l in host_lower or kw_l in norm_lower:
                weight = 32.0 if cat.is_threat or cat.is_restricted else 26.0
                add_evidence(cat_id, "url_structure", "Taxonomy Heuristic", f"URL/host matched category signal '{kw}'", weight)
                break
            if meta_text and len(kw_l) >= 4 and kw_l in meta_text:
                add_evidence(cat_id, "metadata", "Safe Metadata Inspector", f"Page title/meta matched '{kw}'", 30.0)
                break

    # 8. Unverified / Unknown fallback (Category 40 or 150)
    if not scores:
        if domain_age_days is not None and domain_age_days < 30:
            add_evidence(40, "domain_reputation", "Domain Age Analyzer", f"Newly registered unverified domain ({domain_age_days} days)", 55.0)
        else:
            add_evidence(150, "domain_reputation", "Classification Engine", "No verified category signals or reputation evidence available", 50.0)

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    results = []
    for idx, (cat_id, conf) in enumerate(ranked[:5]):
        cat = categories[cat_id]
        evs = evidence_map.get(cat_id, [])
        results.append({
            "category_id": cat_id,
            "category_name": cat.name,
            "category_slug": cat.slug,
            "group_code": cat.group_code,
            "group_name": cat.group_name,
            "is_primary": idx == 0,
            "confidence": round(min(99.0, conf), 2),
            "detection_source": evs[0]["source"] if evs else "Classification Engine",
            "is_threat": cat.is_threat,
            "is_restricted": cat.is_restricted,
            "risk_weight": cat.risk_weight,
            "evidence": evs,
        })

    return {
        "primary": results[0],
        "classifications": results,
        "is_verified_baseline": is_verified_baseline,
    }
