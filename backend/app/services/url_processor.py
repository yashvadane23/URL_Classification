import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse, urlunparse
import idna

# High-value target brands for typosquatting & brand impersonation detection
PROTECTED_BRANDS: Dict[str, str] = {
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "linkedin": "linkedin.com",
    "github": "github.com",
    "dropbox": "dropbox.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "citibank": "citibank.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "cloudflare": "cloudflare.com",
    "okta": "okta.com",
    "docusign": "docusign.com",
    "adobe": "adobe.com",
    "whatsapp": "whatsapp.com",
    "telegram": "telegram.org",
    "fedex": "fedex.com",
    "dhl": "dhl.com",
    "ups": "ups.com",
    "stripe": "stripe.com",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink", "lnkd.in",
}

HIGH_RISK_TLDS = {
    "zip", "mov", "xyz", "top", "gq", "tk", "ml", "ga", "cf", "click", "loan",
    "work", "cam", "cfd", "rest", "sbs", "icu", "cyou", "buzz", "support",
}

TRUSTED_TLDS = {"gov", "edu", "mil", "int"}

SUSPICIOUS_PARAM_NAMES = {
    "redirect", "redir", "url", "next", "goto", "target", "return", "returnurl",
    "callback", "dest", "destination", "token", "session", "auth", "cmd", "exec", "download",
}

MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "gov.in", "ac.in", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn",
}


@dataclass
class ParsedURLInfo:
    raw_url: str
    normalized_url: str
    url_hash: str
    scheme: str
    hostname: str
    ascii_hostname: str
    domain_name: str
    tld: str
    subdomain: str
    subdomain_depth: int
    port: Optional[int]
    path: str
    query: str
    is_ip_host: bool
    is_homograph: bool
    homograph_reasons: List[str] = field(default_factory=list)
    typosquat_target: Optional[str] = None
    is_shortened_url: bool = False
    suspicious_params: List[str] = field(default_factory=list)
    tld_reputation: str = "neutral"
    structural_signals: List[str] = field(default_factory=list)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _extract_domain_parts(hostname: str) -> tuple[str, str, str, int]:
    try:
        ipaddress.ip_address(hostname)
        return hostname, "", "", 0
    except ValueError:
        pass

    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 1:
        return hostname.lower(), hostname.lower(), "", 0

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        domain = ".".join(parts[-3:])
        tld = last_two
        sub_parts = parts[:-3]
    else:
        domain = ".".join(parts[-2:])
        tld = parts[-1]
        sub_parts = parts[:-2]

    subdomain = ".".join(sub_parts)
    return domain, tld, subdomain, len(sub_parts)


def _detect_homograph(hostname: str, ascii_hostname: str) -> tuple[bool, List[str]]:
    reasons: List[str] = []
    if "xn--" in ascii_hostname:
        reasons.append("Punycode (xn--) internationalized domain label detected")
    if any(ord(ch) > 127 for ch in hostname):
        reasons.append("Non-ASCII Unicode characters present in hostname")
    scripts = set()
    for ch in hostname:
        o = ord(ch)
        if 0x0400 <= o <= 0x04FF:
            scripts.add("Cyrillic")
        elif 0x0370 <= o <= 0x03FF:
            scripts.add("Greek")
        elif 0x0041 <= o <= 0x007A:
            scripts.add("Latin")
    if len(scripts) > 1:
        reasons.append(f"Mixed Unicode scripts in hostname: {', '.join(sorted(scripts))}")
    return bool(reasons), reasons


def _detect_typosquat(domain_name: str, hostname: str) -> Optional[str]:
    sld = domain_name.split(".")[0].lower()

    def _delookalike(s: str) -> str:
        return (
            s.replace("0", "o")
            .replace("1", "l")
            .replace("3", "e")
            .replace("5", "s")
            .replace("rn", "m")
            .replace("vv", "w")
        )

    normalized_host = _delookalike(hostname.lower())
    tokens = [t for t in re.split(r"[-_.]", sld) if t]

    for brand, official_domain in PROTECTED_BRANDS.items():
        if domain_name == official_domain or domain_name.endswith("." + official_domain):
            return None
        if brand in hostname or brand in normalized_host:
            return official_domain
        for tok in [sld, *tokens]:
            if len(tok) < 4:
                continue
            norm_tok = _delookalike(tok)
            if norm_tok == brand:
                return official_domain
            dist = _levenshtein(tok, brand)
            norm_dist = _levenshtein(norm_tok, brand)
            max_d = 1 if len(brand) <= 5 else 2
            if 1 <= min(dist, norm_dist) <= max_d:
                return official_domain
    return None


def validate_and_normalize_url(raw_url: str) -> ParsedURLInfo:
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("URL cannot be empty")

    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("URL cannot be empty")
    if len(candidate) > 4096:
        raise ValueError("URL exceeds maximum allowed length (4096 characters)")
    if any(c in candidate for c in ("\n", "\r", "\x00", " ")):
        candidate = candidate.strip()
        if any(c in candidate for c in ("\n", "\r", "\x00")):
            raise ValueError("URL contains invalid control characters")

    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are permitted.")

    if not parsed.hostname:
        raise ValueError("URL is missing a valid hostname")

    raw_host = parsed.hostname.strip(".").lower()
    try:
        ascii_host = idna.encode(raw_host).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"Invalid internationalized domain name: {exc}") from exc

    if not re.match(r"^[a-z0-9.\-:\[\]]+$", ascii_host):
        raise ValueError("Hostname contains invalid characters")

    is_ip_host = False
    try:
        ipaddress.ip_address(ascii_host)
        is_ip_host = True
    except ValueError:
        if "." not in ascii_host and ascii_host != "localhost":
            raise ValueError("Hostname must be a valid domain name or IP address")

    port = parsed.port
    netloc = ascii_host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{ascii_host}:{port}"

    path = parsed.path or "/"
    normalized_url = urlunparse((scheme, netloc, path, "", parsed.query, ""))
    url_hash = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()

    domain_name, tld, subdomain, sub_depth = _extract_domain_parts(ascii_host)
    is_homograph, homograph_reasons = _detect_homograph(raw_host, ascii_host)
    typosquat_target = None if is_ip_host else _detect_typosquat(domain_name, ascii_host)
    is_shortened = domain_name in SHORTENER_DOMAINS

    query_params = parse_qs(parsed.query, keep_blank_values=True)
    suspicious_params: List[str] = []
    for k, vals in query_params.items():
        kl = k.lower()
        if kl in SUSPICIOUS_PARAM_NAMES or any("http://" in v.lower() or "https://" in v.lower() for v in vals):
            suspicious_params.append(k)

    tld_rep = "neutral"
    if tld in HIGH_RISK_TLDS:
        tld_rep = "high_risk"
    elif tld in TRUSTED_TLDS:
        tld_rep = "trusted"

    signals: List[str] = []
    if is_ip_host:
        signals.append("Direct IP address used instead of domain name")
    if parsed.username or parsed.password:
        signals.append("Embedded credentials (@ userinfo) detected in URL")
    if sub_depth >= 3:
        signals.append(f"Excessive subdomain depth ({sub_depth} levels)")
    if len(normalized_url) > 140:
        signals.append(f"Unusually long URL ({len(normalized_url)} chars)")
    if is_homograph:
        signals.extend(homograph_reasons)
    if typosquat_target:
        signals.append(f"Potential typosquatting/impersonation of {typosquat_target}")
    if is_shortened:
        signals.append(f"Known URL shortener domain ({domain_name})")
    if suspicious_params:
        signals.append(f"Suspicious query parameters: {', '.join(suspicious_params)}")
    if tld_rep == "high_risk":
        signals.append(f"High-abuse TLD (.{tld})")
    if scheme == "http":
        signals.append("Unencrypted HTTP transport (no TLS)")

    return ParsedURLInfo(
        raw_url=raw_url,
        normalized_url=normalized_url,
        url_hash=url_hash,
        scheme=scheme,
        hostname=raw_host,
        ascii_hostname=ascii_host,
        domain_name=domain_name,
        tld=tld,
        subdomain=subdomain,
        subdomain_depth=sub_depth,
        port=port,
        path=path,
        query=parsed.query,
        is_ip_host=is_ip_host,
        is_homograph=is_homograph,
        homograph_reasons=homograph_reasons,
        typosquat_target=typosquat_target,
        is_shortened_url=is_shortened,
        suspicious_params=suspicious_params,
        tld_reputation=tld_rep,
        structural_signals=signals,
    )
