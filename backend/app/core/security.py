import base64
import hashlib
import ipaddress
import secrets
import socket
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings

settings = get_settings()
_password_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)

# Reserved / internal IP networks that must NEVER be fetched via SSRF
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local / cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),     # Private
    ipaddress.ip_network("192.0.0.0/24"),      # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),    # Private
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),       # Multicast
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),          # Unique local
    ipaddress.ip_network("fe80::/10"),         # Link-local
    ipaddress.ip_network("ff00::/8"),          # Multicast
]


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return _password_hasher.verify(hashed, password)
    except (VerifyMismatchError, Exception):
        return False


def create_access_token(
    subject: str,
    role: str,
    jti: Optional[str] = None,
    expires_delta: Optional[timedelta] = None,
) -> Tuple[str, str, datetime]:
    token_jti = jti or secrets.token_urlsafe(16)
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload = {
        "sub": subject,
        "role": role,
        "type": "access",
        "jti": token_jti,
        "iat": datetime.now(timezone.utc),
        "exp": expire,
    }
    encoded = jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")
    return encoded, token_jti, expire


def create_refresh_token(subject: str, role: str) -> Tuple[str, str, datetime]:
    token_jti = secrets.token_urlsafe(24)
    expire = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    payload = {
        "sub": subject,
        "role": role,
        "type": "refresh",
        "jti": token_jti,
        "iat": datetime.now(timezone.utc),
        "exp": expire,
    }
    encoded = jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")
    return encoded, token_jti, expire


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def _get_fernet() -> Fernet:
    raw = settings.ENCRYPTION_KEY.strip()
    if raw:
        try:
            return Fernet(raw.encode("utf-8"))
        except Exception:
            pass
    digest = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def mask_secret(secret: Optional[str]) -> str:
    if not secret:
        return ""
    if len(secret) <= 6:
        return "*" * len(secret)
    return f"{secret[:3]}{'*' * min(12, len(secret) - 5)}{secret[-2:]}"


def is_ip_blocked(ip_str: str) -> Tuple[bool, str]:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True, "Invalid IP address"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return True, f"Restricted IP range ({addr})"

    for net in _BLOCKED_NETWORKS:
        if addr in net:
            return True, f"Blocked network ({net})"

    return False, ""


def validate_url_ssrf(url: str, resolve_dns: bool = True) -> Tuple[bool, Optional[str], List[str]]:
    """
    Validates a URL against SSRF rules.
    Returns (is_safe, error_reason, resolved_public_ips).
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "Malformed URL", []

    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsupported scheme '{parsed.scheme}'", []

    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname", []

    lower_host = hostname.lower().strip(".")
    if lower_host in ("localhost", "localhost.localdomain", "metadata.google.internal", "ip6-localhost"):
        return False, f"Blocked internal hostname '{hostname}'", []

    if lower_host.endswith((".local", ".internal", ".localhost", ".arpa")):
        return False, f"Blocked internal domain suffix '{hostname}'", []

    # Check if hostname is already an IP literal
    try:
        ip_obj = ipaddress.ip_address(hostname)
        blocked, reason = is_ip_blocked(str(ip_obj))
        if blocked:
            return False, f"SSRF protection blocked IP literal: {reason}", []
        return True, None, [str(ip_obj)]
    except ValueError:
        pass

    if not resolve_dns:
        return True, None, []

    resolved_ips: List[str] = []
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        for info in infos:
            ip_addr = info[4][0]
            # Strip IPv6 scope id if present
            ip_addr = ip_addr.split("%")[0]
            blocked, reason = is_ip_blocked(ip_addr)
            if blocked:
                return False, f"DNS resolution returned restricted IP ({ip_addr}): {reason}", []
            if ip_addr not in resolved_ips:
                resolved_ips.append(ip_addr)
    except socket.gaierror:
        # Unresolvable domain is not an SSRF bypass; caller handles offline/NXDOMAIN gracefully
        return True, None, []
    except Exception as exc:
        return False, f"DNS validation error: {exc}", []

    return True, None, resolved_ips
