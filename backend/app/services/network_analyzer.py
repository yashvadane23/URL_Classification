import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from app.core.config import get_settings
from app.core.security import is_ip_blocked, validate_url_ssrf

settings = get_settings()

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_DESC_RE = re.compile(
    r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']',
    re.IGNORECASE | re.DOTALL,
)
_PASSWORD_INPUT_RE = re.compile(r'<input[^>]+type=["\']password["\']', re.IGNORECASE)
_FORM_RE = re.compile(r"<form[^>]*>", re.IGNORECASE)


def resolve_dns_records(domain: str) -> Dict[str, Any]:
    """Resolves A, AAAA, MX, TXT, NS, CNAME records with short strict timeouts."""
    records: List[Dict[str, Any]] = []
    nameservers: List[str] = []
    resolved_ips: List[str] = []
    errors: List[str] = []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    resolver.timeout = 2.0

    for rtype in ("A", "AAAA", "NS", "MX", "TXT", "CNAME"):
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                val = str(rdata).rstrip(".")
                records.append({
                    "record_type": rtype,
                    "value": val,
                    "ttl": int(getattr(answers.rrset, "ttl", 0) or 0),
                })
                if rtype in ("A", "AAAA"):
                    ip_clean = val.split("%")[0]
                    if ip_clean not in resolved_ips:
                        resolved_ips.append(ip_clean)
                elif rtype == "NS":
                    if val not in nameservers:
                        nameservers.append(val)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except Exception as exc:
            errors.append(f"{rtype}: {type(exc).__name__}")

    # Fallback socket lookup if dnspython A record failed
    if not resolved_ips:
        try:
            infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
            for info in infos:
                ip_clean = info[4][0].split("%")[0]
                if ip_clean not in resolved_ips:
                    resolved_ips.append(ip_clean)
                    records.append({"record_type": "A", "value": ip_clean, "ttl": None})
        except Exception:
            pass

    return {
        "records": records,
        "nameservers": nameservers,
        "resolved_ips": resolved_ips,
        "errors": errors,
    }


def inspect_ssl_certificate(hostname: str, port: int = 443) -> Dict[str, Any]:
    """Connects via TLS (only to non-private IPs) and parses X.509 certificate metadata."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        target_ip = None
        for info in infos:
            candidate = info[4][0].split("%")[0]
            blocked, _ = is_ip_blocked(candidate)
            if not blocked:
                target_ip = candidate
                break
        if not target_ip:
            return {"has_https": False, "is_valid": False, "error_message": "No public IP available for TLS inspection"}
    except Exception as exc:
        return {"has_https": False, "is_valid": False, "error_message": f"DNS resolution failed: {exc}"}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((target_ip, port), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()
                cert = x509.load_der_x509_certificate(der_cert, default_backend())
                now = datetime.now(timezone.utc)
                valid_from = cert.not_valid_before_utc
                valid_until = cert.not_valid_after_utc
                days_remaining = (valid_until - now).days
                san_list: List[str] = []
                try:
                    ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    san_list = ext.value.get_values_for_type(x509.DNSName)[:25]
                except Exception:
                    pass

                return {
                    "has_https": True,
                    "is_valid": valid_from <= now <= valid_until,
                    "issuer": cert.issuer.rfc4514_string(),
                    "subject": cert.subject.rfc4514_string(),
                    "serial_number": hex(cert.serial_number),
                    "tls_version": tls_version,
                    "valid_from": valid_from,
                    "valid_until": valid_until,
                    "days_remaining": days_remaining,
                    "san_domains": san_list,
                    "error_message": None,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"has_https": True, "is_valid": False, "error_message": f"Certificate verification error: {exc}"}
    except Exception as exc:
        return {"has_https": False, "is_valid": False, "error_message": f"TLS handshake failed: {type(exc).__name__}: {exc}"}


def fetch_url_safely(url: str) -> Dict[str, Any]:
    """
    SSRF-safe HTTP inspection:
    - Validates initial URL & every redirect hop against private/loopback/reserved IP blocks.
    - Pins resolved IPs / validates before each hop.
    - Caps redirects, timeout, and response body bytes.
    - Never executes scripts or saves payloads.
    """
    is_safe, reason, resolved_ips = validate_url_ssrf(url, resolve_dns=True)
    if not is_safe:
        return {
            "ssrf_blocked": True,
            "fetch_error": reason,
            "final_url": url,
            "redirect_chain": [],
            "http_status": None,
            "page_title": None,
            "page_description": None,
            "content_type": None,
            "has_password_form": False,
            "form_count": 0,
            "resolved_ips": [],
            "body_excerpt": "",
        }

    redirect_chain: List[Dict[str, Any]] = []
    current_url = url
    max_hops = settings.FETCH_MAX_REDIRECTS
    final_status: Optional[int] = None
    content_type: Optional[str] = None
    body_text = ""
    fetch_error: Optional[str] = None

    headers = {
        "User-Agent": "AegisURL-ThreatIntel/1.0 (+https://security-scanner.local; read-only inspection)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    try:
        with httpx.Client(
            timeout=httpx.Timeout(settings.FETCH_TIMEOUT_SECONDS),
            follow_redirects=False,
            verify=True,
        ) as client:
            for hop in range(max_hops + 1):
                hop_safe, hop_reason, hop_ips = validate_url_ssrf(current_url, resolve_dns=True)
                if not hop_safe:
                    return {
                        "ssrf_blocked": True,
                        "fetch_error": f"Redirect blocked by SSRF protection: {hop_reason}",
                        "final_url": current_url,
                        "redirect_chain": redirect_chain,
                        "http_status": final_status,
                        "page_title": None,
                        "page_description": None,
                        "content_type": content_type,
                        "has_password_form": False,
                        "form_count": 0,
                        "resolved_ips": resolved_ips,
                        "body_excerpt": "",
                    }
                if hop_ips and not resolved_ips:
                    resolved_ips = hop_ips

                t0 = time.perf_counter()
                with client.stream("GET", current_url, headers=headers) as resp:
                    # Verify connected peer IP against DNS rebinding attacks
                    net_stream = resp.extensions.get("network_stream")
                    if net_stream is not None:
                        try:
                            peer = net_stream.get_extra_info("peername")
                            if peer and isinstance(peer, tuple) and peer[0]:
                                peer_ip = str(peer[0]).split("%")[0]
                                peer_blocked, peer_reason = is_ip_blocked(peer_ip)
                                if peer_blocked:
                                    return {
                                        "ssrf_blocked": True,
                                        "fetch_error": f"DNS rebinding / peer IP blocked ({peer_ip}): {peer_reason}",
                                        "final_url": current_url,
                                        "redirect_chain": redirect_chain,
                                        "http_status": None,
                                        "page_title": None,
                                        "page_description": None,
                                        "content_type": None,
                                        "has_password_form": False,
                                        "form_count": 0,
                                        "resolved_ips": resolved_ips,
                                        "body_excerpt": "",
                                    }
                        except Exception:
                            pass

                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    final_status = resp.status_code
                    content_type = resp.headers.get("content-type", "")
                    location = resp.headers.get("location")

                    redirect_chain.append({
                        "hop": hop,
                        "url": current_url,
                        "status_code": resp.status_code,
                        "location": location,
                        "latency_ms": elapsed_ms,
                    })

                    if resp.status_code in (301, 302, 303, 307, 308) and location:
                        next_url = urljoin(current_url, location)
                        parsed_next = urlparse(next_url)
                        if parsed_next.scheme.lower() not in ("http", "https"):
                            fetch_error = f"Blocked non-HTTP redirect scheme: {parsed_next.scheme}"
                            break
                        current_url = next_url
                        continue

                    if "text" in content_type.lower() or "html" in content_type.lower() or "json" in content_type.lower() or not content_type:
                        chunks = []
                        total = 0
                        for chunk in resp.iter_bytes(chunk_size=8192):
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= settings.FETCH_MAX_BYTES:
                                break
                        raw_bytes = b"".join(chunks)
                        body_text = raw_bytes.decode("utf-8", errors="replace")
                    break
            else:
                fetch_error = f"Exceeded maximum redirect hops ({max_hops})"
    except Exception as exc:
        fetch_error = f"{type(exc).__name__}: {str(exc)[:240]}"

    title = None
    desc = None
    if body_text:
        m_title = _TITLE_RE.search(body_text)
        if m_title:
            title = re.sub(r"\s+", " ", m_title.group(1)).strip()[:400]
        m_desc = _META_DESC_RE.search(body_text)
        if m_desc:
            desc = re.sub(r"\s+", " ", m_desc.group(1)).strip()[:600]

    has_password = bool(_PASSWORD_INPUT_RE.search(body_text)) if body_text else False
    form_count = len(_FORM_RE.findall(body_text)) if body_text else 0

    return {
        "ssrf_blocked": False,
        "fetch_error": fetch_error,
        "final_url": current_url,
        "redirect_chain": redirect_chain,
        "http_status": final_status,
        "page_title": title,
        "page_description": desc,
        "content_type": content_type,
        "has_password_form": has_password,
        "form_count": form_count,
        "resolved_ips": resolved_ips,
        "body_excerpt": body_text[:4000] if body_text else "",
    }


def lookup_rdap_domain(domain: str) -> Dict[str, Any]:
    """Queries public RDAP for registration age & registrar when external network is available."""
    try:
        with httpx.Client(timeout=3.5) as client:
            resp = client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code != 200:
                return {}
            data = resp.json()
            reg_date = None
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    try:
                        reg_date = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    except Exception:
                        pass
            registrar = None
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vcard = ent.get("vcardArray", [None, []])[1]
                    for field in vcard:
                        if isinstance(field, list) and field[0] == "fn":
                            registrar = str(field[3])
                            break
            age_days = None
            if reg_date:
                age_days = max(0, (datetime.now(timezone.utc) - reg_date).days)
            return {
                "registration_date": reg_date,
                "domain_age_days": age_days,
                "registrar": registrar,
                "rdap_status": data.get("status", []),
            }
    except Exception:
        return {}


def lookup_ip_basic(ip_address: str) -> Dict[str, Any]:
    """Checks basic IP classification and optional ipinfo/RDAP metadata."""
    blocked, reason = is_ip_blocked(ip_address)
    try:
        ip_obj = ipaddress.ip_address(ip_address)
        ip_ver = ip_obj.version
    except ValueError:
        ip_ver = 4

    result: Dict[str, Any] = {
        "ip_address": ip_address,
        "ip_version": ip_ver,
        "is_private": blocked,
        "asn": None,
        "as_org": None,
        "isp": None,
        "country_code": None,
        "country_name": None,
        "city": None,
    }
    if blocked:
        result["as_org"] = f"Reserved/Private ({reason})"
        return result

    try:
        headers = {}
        url = f"https://ipinfo.io/{ip_address}/json"
        if settings.IPINFO_TOKEN:
            headers["Authorization"] = f"Bearer {settings.IPINFO_TOKEN}"
        with httpx.Client(timeout=3.0) as client:
            resp = client.get(url, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                org = data.get("org", "")
                if org.startswith("AS"):
                    parts = org.split(" ", 1)
                    result["asn"] = parts[0]
                    result["as_org"] = parts[1] if len(parts) > 1 else org
                    result["isp"] = result["as_org"]
                result["country_code"] = data.get("country")
                result["city"] = data.get("city")
    except Exception:
        pass
    return result
