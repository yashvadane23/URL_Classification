import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session, joinedload

from app.core.config import get_settings
from app.core.redis_client import cache_manager
from app.models.classification import ClassificationEvidence, URLClassification
from app.models.scan import CachedReputation, DNSRecord, Domain, IPIntelligence, SSLInfo, ScanResult, URLScan
from app.models.threat import ThreatIntelligence
from app.models.vendor import VendorResponse
from app.services.blocking_service import evaluate_blocking_policy, log_blocking_event
from app.services.classifier import classify_url_multi_evidence
from app.services.network_analyzer import (
    fetch_url_safely,
    inspect_ssl_certificate,
    lookup_ip_basic,
    lookup_rdap_domain,
    resolve_dns_records,
)
from app.services.risk_engine import calculate_risk_score
from app.services.settings_helper import get_runtime_setting
from app.services.url_processor import ParsedURLInfo, validate_and_normalize_url
from app.services.vendor_connectors import evaluate_vendors_for_url

settings = get_settings()


def _serialize_scan_detail(scan: URLScan, db: Session) -> Dict[str, Any]:
    result = scan.result
    domain_obj = db.query(Domain).filter(Domain.id == scan.domain_id).first() if scan.domain_id else None
    ip_obj = db.query(IPIntelligence).filter(IPIntelligence.id == scan.ip_intel_id).first() if scan.ip_intel_id else None
    dns_rows = db.query(DNSRecord).filter(DNSRecord.domain_id == domain_obj.id).all() if domain_obj else []
    ssl_row = (
        db.query(SSLInfo)
        .filter(SSLInfo.domain_id == domain_obj.id)
        .order_by(SSLInfo.checked_at.desc())
        .first()
        if domain_obj
        else None
    )

    classifications_out = []
    for cls in sorted(scan.classifications, key=lambda c: (not c.is_primary, -c.confidence)):
        classifications_out.append({
            "category_id": cls.category_id,
            "category_name": cls.category.name if cls.category else "Unknown",
            "group_code": cls.category.group_code if cls.category else "L",
            "group_name": cls.category.group_name if cls.category else "Additional Categories",
            "is_primary": cls.is_primary,
            "confidence": cls.confidence,
            "detection_source": cls.detection_source,
            "evidence": [
                {
                    "evidence_type": ev.evidence_type,
                    "source": ev.source,
                    "signal": ev.signal,
                    "weight": ev.weight,
                }
                for ev in cls.evidence_items
            ],
        })

    vendor_out = []
    for vr in scan.vendor_responses:
        vendor_out.append({
            "vendor_id": vr.vendor_id,
            "vendor_slug": vr.vendor.slug if vr.vendor else "",
            "vendor_name": vr.vendor.name if vr.vendor else "Vendor",
            "vendor_category": vr.vendor.vendor_category if vr.vendor else "",
            "verdict": vr.verdict,
            "confidence": vr.confidence,
            "detection_details": vr.detection_details,
            "response_time_ms": vr.response_time_ms,
            "last_checked": vr.checked_at.isoformat() if vr.checked_at else None,
            "integration_status": vr.integration_status,
        })

    return {
        "id": scan.id,
        "submitted_url": scan.submitted_url,
        "normalized_url": scan.normalized_url,
        "url_hash": scan.url_hash,
        "scheme": scan.scheme,
        "hostname": scan.hostname,
        "domain_name": scan.domain_name,
        "resolved_ip": scan.resolved_ip,
        "verdict_status": scan.verdict_status,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "confidence_score": scan.confidence_score,
        "analysis_completeness": scan.analysis_completeness,
        "primary_category": classifications_out[0] if classifications_out else None,
        "classifications": classifications_out,
        "is_blocked": scan.is_blocked,
        "block_reason": scan.block_reason,
        "cache_hit": scan.cache_hit,
        "scan_duration_ms": scan.scan_duration_ms,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "result": {
            "final_url": result.final_url if result else scan.normalized_url,
            "redirect_chain": result.redirect_chain if result else [],
            "http_status": result.http_status if result else None,
            "page_title": result.page_title if result else None,
            "page_description": result.page_description if result else None,
            "content_type": result.content_type if result else None,
            "is_shortened_url": result.is_shortened_url if result else False,
            "suspicious_params": result.suspicious_params if result else [],
            "subdomain_depth": result.subdomain_depth if result else 0,
            "phishing_indicators": result.phishing_indicators if result else [],
            "malware_indicators": result.malware_indicators if result else [],
            "adult_indicators": result.adult_indicators if result else [],
            "risk_reasons": result.risk_reasons if result else [],
            "vendor_summary": result.vendor_summary if result else {},
            "network_details": result.network_details if result else {},
            "ssrf_blocked": result.ssrf_blocked if result else False,
            "fetch_error": result.fetch_error if result else None,
        },
        "domain_intelligence": {
            "domain_name": domain_obj.domain_name,
            "tld": domain_obj.tld,
            "registrar": domain_obj.registrar,
            "registration_date": domain_obj.registration_date.isoformat() if domain_obj.registration_date else None,
            "domain_age_days": domain_obj.domain_age_days,
            "nameservers": domain_obj.nameservers,
            "is_homograph": domain_obj.is_homograph,
            "typosquat_target": domain_obj.typosquat_target,
            "tld_reputation": domain_obj.tld_reputation,
            "reputation_score": domain_obj.reputation_score,
            "dns_records": [
                {"record_type": r.record_type, "value": r.value, "ttl": r.ttl}
                for r in dns_rows
            ],
            "ssl_info": {
                "has_https": ssl_row.has_https,
                "is_valid": ssl_row.is_valid,
                "issuer": ssl_row.issuer,
                "subject": ssl_row.subject,
                "tls_version": ssl_row.tls_version,
                "valid_from": ssl_row.valid_from.isoformat() if ssl_row.valid_from else None,
                "valid_until": ssl_row.valid_until.isoformat() if ssl_row.valid_until else None,
                "days_remaining": ssl_row.days_remaining,
                "san_domains": ssl_row.san_domains,
                "error_message": ssl_row.error_message,
            } if ssl_row else None,
        } if domain_obj else None,
        "ip_intelligence": {
            "ip_address": ip_obj.ip_address,
            "ip_version": ip_obj.ip_version,
            "asn": ip_obj.asn,
            "as_org": ip_obj.as_org,
            "isp": ip_obj.isp,
            "country_code": ip_obj.country_code,
            "city": ip_obj.city,
            "is_private": ip_obj.is_private,
            "reputation_status": ip_obj.reputation_status,
        } if ip_obj else None,
        "vendor_comparison": vendor_out,
    }


def fast_cached_lookup(db: Session, raw_url: str) -> Optional[Dict[str, Any]]:
    """
    Ultra-fast cached reputation lookup targeting <50ms.
    Checks Redis/in-memory cache first, then DB CachedReputation table.
    """
    t0 = time.perf_counter()
    url_info = validate_and_normalize_url(raw_url)
    cache_key = f"url_rep:{url_info.url_hash}"
    cached = cache_manager.get_json(cache_key)
    if cached:
        cached["cache_hit"] = True
        cached["lookup_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return cached

    row = db.query(CachedReputation).filter(CachedReputation.url_hash == url_info.url_hash).first()
    now = datetime.now(timezone.utc)
    if row and row.expires_at.replace(tzinfo=timezone.utc) > now and row.payload:
        payload = dict(row.payload)
        payload["cache_hit"] = True
        payload["lookup_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        cache_manager.set_json(cache_key, payload, ttl_seconds=settings.CACHE_TTL_SECONDS)
        return payload

    return None


def _match_threat_intelligence(db: Session, url_info: ParsedURLInfo, resolved_ip: Optional[str]) -> List[Dict[str, Any]]:
    indicators = [url_info.normalized_url, url_info.domain_name, url_info.ascii_hostname]
    if resolved_ip:
        indicators.append(resolved_ip)

    rows = (
        db.query(ThreatIntelligence)
        .filter(ThreatIntelligence.is_active.is_(True), ThreatIntelligence.indicator.in_(indicators))
        .all()
    )
    return [
        {
            "id": r.id,
            "indicator": r.indicator,
            "indicator_type": r.indicator_type,
            "threat_type": r.threat_type,
            "severity": r.severity,
            "confidence": r.confidence,
            "source": r.source,
            "description": r.description,
        }
        for r in rows
    ]


def execute_url_scan(
    db: Session,
    raw_url: str,
    *,
    user_id: Optional[int] = None,
    bulk_job_id: Optional[int] = None,
    use_cache: bool = True,
    run_live_network: bool = True,
) -> Dict[str, Any]:
    t_start = time.perf_counter()
    url_info = validate_and_normalize_url(raw_url)

    effective_live_network = run_live_network and bool(get_runtime_setting(db, "live_network_inspection", True))
    effective_live_vendors = run_live_network and bool(get_runtime_setting(db, "live_vendor_queries", True))
    cache_ttl = int(get_runtime_setting(db, "cache_ttl_seconds", settings.CACHE_TTL_SECONDS) or settings.CACHE_TTL_SECONDS)

    # Return cached scan result quickly when allowed
    if use_cache and bulk_job_id is None:
        cached = fast_cached_lookup(db, raw_url)
        if cached:
            return cached

    # 1. DNS & Network Inspection (concurrently for HTTP/SSL/RDAP)
    if effective_live_network and not url_info.is_ip_host:
        dns_data = resolve_dns_records(url_info.ascii_hostname)
    elif url_info.is_ip_host:
        dns_data = {"records": [], "nameservers": [], "resolved_ips": [url_info.ascii_hostname], "errors": []}
    else:
        dns_data = {"records": [], "nameservers": [], "resolved_ips": [], "errors": []}

    resolved_ip = dns_data["resolved_ips"][0] if dns_data["resolved_ips"] else None

    if effective_live_network:
        with ThreadPoolExecutor(max_workers=3) as pool:
            fut_net = pool.submit(fetch_url_safely, url_info.normalized_url)
            fut_ssl = (
                pool.submit(inspect_ssl_certificate, url_info.ascii_hostname, url_info.port or 443)
                if url_info.scheme == "https"
                else None
            )
            fut_rdap = pool.submit(lookup_rdap_domain, url_info.domain_name) if not url_info.is_ip_host else None

            network_data = fut_net.result()
            if not resolved_ip and network_data.get("resolved_ips"):
                resolved_ip = network_data["resolved_ips"][0]
            ssl_data = (
                fut_ssl.result()
                if fut_ssl and not network_data.get("ssrf_blocked")
                else {"has_https": False, "is_valid": False, "error_message": "HTTP scheme or SSRF blocked"}
            )
            rdap_data = fut_rdap.result() if fut_rdap else {}
    else:
        network_data = {
            "ssrf_blocked": False,
            "fetch_error": None,
            "final_url": url_info.normalized_url,
            "redirect_chain": [],
            "http_status": None,
            "page_title": None,
            "page_description": None,
            "content_type": None,
            "has_password_form": False,
            "form_count": 0,
            "resolved_ips": dns_data["resolved_ips"],
            "body_excerpt": "",
        }
        ssl_data = {"has_https": url_info.scheme == "https", "is_valid": False, "error_message": "Live network disabled"}
        rdap_data = {}

    # 2. Upsert Domain record
    domain_obj = db.query(Domain).filter(Domain.domain_name == url_info.domain_name).first()
    if not domain_obj:
        domain_obj = Domain(
            domain_name=url_info.domain_name,
            tld=url_info.tld,
            nameservers=dns_data["nameservers"],
            is_homograph=url_info.is_homograph,
            typosquat_target=url_info.typosquat_target,
            tld_reputation=url_info.tld_reputation,
        )
        db.add(domain_obj)
        db.flush()
    else:
        if dns_data["nameservers"]:
            domain_obj.nameservers = dns_data["nameservers"]
        domain_obj.is_homograph = url_info.is_homograph
        domain_obj.typosquat_target = url_info.typosquat_target
        domain_obj.tld_reputation = url_info.tld_reputation
        domain_obj.last_analyzed_at = datetime.now(timezone.utc)

    if rdap_data:
        if rdap_data.get("registrar"):
            domain_obj.registrar = rdap_data["registrar"]
        if rdap_data.get("registration_date"):
            domain_obj.registration_date = rdap_data["registration_date"]
        if rdap_data.get("domain_age_days") is not None:
            domain_obj.domain_age_days = rdap_data["domain_age_days"]
        domain_obj.whois_raw = {"rdap_status": rdap_data.get("rdap_status", [])}

    # Replace recent DNS records for domain
    if dns_data["records"]:
        db.query(DNSRecord).filter(DNSRecord.domain_id == domain_obj.id).delete()
        for rec in dns_data["records"][:30]:
            db.add(
                DNSRecord(
                    domain_id=domain_obj.id,
                    record_type=rec["record_type"],
                    value=rec["value"][:1000],
                    ttl=rec.get("ttl"),
                )
            )

    # Record SSL info
    if ssl_data:
        db.add(
            SSLInfo(
                domain_id=domain_obj.id,
                hostname=url_info.ascii_hostname,
                has_https=bool(ssl_data.get("has_https", False)),
                is_valid=bool(ssl_data.get("is_valid", False)),
                issuer=ssl_data.get("issuer"),
                subject=ssl_data.get("subject"),
                serial_number=ssl_data.get("serial_number"),
                tls_version=ssl_data.get("tls_version"),
                valid_from=ssl_data.get("valid_from"),
                valid_until=ssl_data.get("valid_until"),
                days_remaining=ssl_data.get("days_remaining"),
                san_domains=ssl_data.get("san_domains", []),
                error_message=ssl_data.get("error_message"),
            )
        )

    # 3. IP Intelligence
    ip_obj = None
    if resolved_ip:
        ip_obj = db.query(IPIntelligence).filter(IPIntelligence.ip_address == resolved_ip).first()
        if not ip_obj:
            ip_meta = lookup_ip_basic(resolved_ip) if effective_live_network else {"ip_version": 4, "is_private": False}
            ip_obj = IPIntelligence(
                ip_address=resolved_ip,
                ip_version=ip_meta.get("ip_version", 4),
                asn=ip_meta.get("asn"),
                as_org=ip_meta.get("as_org"),
                isp=ip_meta.get("isp"),
                country_code=ip_meta.get("country_code"),
                city=ip_meta.get("city"),
                is_private=bool(ip_meta.get("is_private", False)),
            )
            db.add(ip_obj)
            db.flush()

    # 4. Threat Intelligence IOC Match
    threat_hits = _match_threat_intelligence(db, url_info, resolved_ip)

    # 5. Worldwide Vendor Evaluation
    vendor_results = evaluate_vendors_for_url(
        db=db,
        url=url_info.normalized_url,
        domain=url_info.domain_name,
        resolved_ip=resolved_ip,
        domain_resolved_by_standard_dns=bool(dns_data["resolved_ips"]),
        run_live_checks=effective_live_vendors,
    )

    # 6. 150-Category Classification
    classification_data = classify_url_multi_evidence(
        db=db,
        url_info=url_info,
        network_data=network_data,
        threat_hits=threat_hits,
        vendor_verdicts=vendor_results,
        domain_age_days=domain_obj.domain_age_days,
    )

    # 7. Risk Scoring
    risk_data = calculate_risk_score(
        url_info=url_info,
        vendor_results=vendor_results,
        threat_hits=threat_hits,
        classification_data=classification_data,
        dns_data=dns_data,
        ssl_data=ssl_data,
        network_data=network_data,
        domain_age_days=domain_obj.domain_age_days,
    )

    # Update domain reputation score
    domain_obj.reputation_score = round(100.0 - risk_data["risk_score"], 2)

    # 8. Blocking Policy Evaluation
    primary_cat = classification_data["primary"]
    blocking_eval = evaluate_blocking_policy(
        db,
        url=url_info.normalized_url,
        domain=url_info.domain_name,
        resolved_ip=resolved_ip,
        verdict_status=risk_data["verdict_status"],
        primary_category_id=primary_cat["category_id"],
        primary_group_code=primary_cat["group_code"],
        is_restricted_category=primary_cat["is_restricted"],
        actor_user_id=user_id,
    )

    duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    # 9. Persist URLScan & Related Records
    scan = URLScan(
        submitted_url=raw_url,
        normalized_url=url_info.normalized_url,
        url_hash=url_info.url_hash,
        scheme=url_info.scheme,
        hostname=url_info.ascii_hostname,
        domain_name=url_info.domain_name,
        resolved_ip=resolved_ip,
        domain_id=domain_obj.id,
        ip_intel_id=ip_obj.id if ip_obj else None,
        user_id=user_id,
        bulk_job_id=bulk_job_id,
        verdict_status=risk_data["verdict_status"],
        risk_score=risk_data["risk_score"],
        risk_level=risk_data["risk_level"],
        confidence_score=risk_data["confidence_score"],
        analysis_completeness=risk_data["analysis_completeness"],
        primary_category_id=primary_cat["category_id"],
        is_blocked=blocking_eval["is_blocked"],
        block_reason=blocking_eval["reason"] if blocking_eval["is_blocked"] else None,
        cache_hit=False,
        scan_duration_ms=duration_ms,
    )
    db.add(scan)
    db.flush()

    phishing_inds = [s for s in url_info.structural_signals if "typosquat" in s.lower() or "homograph" in s.lower()]
    if network_data.get("has_password_form"):
        phishing_inds.append("HTML password/login form observed")
    malware_inds = [h["description"] or h["threat_type"] for h in threat_hits if h["threat_type"] in ("malware", "ransomware", "c2", "botnet")]
    adult_inds = [c["category_name"] for c in classification_data["classifications"] if c["group_code"] == "C"]

    db.add(
        ScanResult(
            scan_id=scan.id,
            final_url=network_data.get("final_url"),
            redirect_chain=network_data.get("redirect_chain", []),
            http_status=network_data.get("http_status"),
            page_title=network_data.get("page_title"),
            page_description=network_data.get("page_description"),
            content_type=network_data.get("content_type"),
            is_shortened_url=url_info.is_shortened_url,
            suspicious_params=url_info.suspicious_params,
            subdomain_depth=url_info.subdomain_depth,
            phishing_indicators=phishing_inds,
            malware_indicators=malware_inds,
            adult_indicators=adult_inds,
            risk_reasons=risk_data["risk_reasons"],
            vendor_summary=risk_data["vendor_summary"],
            network_details={
                "structural_signals": url_info.structural_signals,
                "dns_errors": dns_data.get("errors", []),
                "form_count": network_data.get("form_count", 0),
            },
            ssrf_blocked=bool(network_data.get("ssrf_blocked", False)),
            fetch_error=network_data.get("fetch_error"),
        )
    )

    for cls_item in classification_data["classifications"]:
        cls_row = URLClassification(
            scan_id=scan.id,
            category_id=cls_item["category_id"],
            is_primary=cls_item["is_primary"],
            confidence=cls_item["confidence"],
            detection_source=cls_item["detection_source"],
        )
        db.add(cls_row)
        db.flush()
        for ev in cls_item["evidence"]:
            db.add(
                ClassificationEvidence(
                    classification_id=cls_row.id,
                    evidence_type=ev["evidence_type"],
                    source=ev["source"],
                    signal=ev["signal"],
                    weight=ev["weight"],
                )
            )

    for vr in vendor_results:
        db.add(
            VendorResponse(
                scan_id=scan.id,
                vendor_id=vr["vendor_id"],
                verdict=vr["verdict"],
                confidence=vr["confidence"],
                detection_details=vr["detection_details"],
                response_time_ms=vr["response_time_ms"],
                integration_status=vr["integration_status"],
                raw_excerpt=vr.get("raw_excerpt", {}),
            )
        )

    if blocking_eval["is_blocked"]:
        log_blocking_event(
            db,
            action="auto_block_on_scan",
            target=url_info.normalized_url,
            decision="block",
            enforcement_confirmed=blocking_eval["enforcement_confirmed"],
            actor_user_id=user_id,
            details={"scan_id": scan.id, "reason": blocking_eval["reason"]},
        )

    db.commit()

    # Reload full relations for serialization & caching
    loaded_scan = (
        db.query(URLScan)
        .options(
            joinedload(URLScan.result),
            joinedload(URLScan.classifications).joinedload(URLClassification.category),
            joinedload(URLScan.classifications).joinedload(URLClassification.evidence_items),
            joinedload(URLScan.vendor_responses).joinedload(VendorResponse.vendor),
        )
        .filter(URLScan.id == scan.id)
        .first()
    )
    serialized = _serialize_scan_detail(loaded_scan, db)

    # Persist CachedReputation & Redis/Memory cache
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=cache_ttl)
    cached_row = db.query(CachedReputation).filter(CachedReputation.url_hash == url_info.url_hash).first()
    if not cached_row:
        cached_row = CachedReputation(
            url_hash=url_info.url_hash,
            normalized_url=url_info.normalized_url,
            domain_name=url_info.domain_name,
            last_scan_id=scan.id,
            verdict_status=scan.verdict_status,
            risk_score=scan.risk_score,
            primary_category_name=primary_cat["category_name"],
            payload=serialized,
            expires_at=expires_at,
        )
        db.add(cached_row)
    else:
        cached_row.last_scan_id = scan.id
        cached_row.verdict_status = scan.verdict_status
        cached_row.risk_score = scan.risk_score
        cached_row.primary_category_name = primary_cat["category_name"]
        cached_row.payload = serialized
        cached_row.expires_at = expires_at
    db.commit()

    cache_manager.set_json(f"url_rep:{url_info.url_hash}", serialized, ttl_seconds=cache_ttl)
    return serialized
