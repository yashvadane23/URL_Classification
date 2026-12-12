from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.auth import Permission, Role, RolePermission, User
from app.models.blocking import AllowlistEntry, BlockingRule
from app.models.operations import SystemSetting
from app.models.threat import ThreatIntelligence
from app.services.categories_seed import seed_categories
from app.services.vendor_registry import seed_vendors


DEFAULT_PERMISSIONS = [
    ("scan:read", "View URL scans and threat intelligence"),
    ("scan:create", "Submit single and bulk URL scans"),
    ("blocking:manage", "Manage URL blocking rules, allowlists, and blocklists"),
    ("reports:generate", "Generate and export investigation reports"),
    ("vendors:manage", "Configure and test worldwide vendor integrations"),
    ("admin:users", "Manage users, roles, and permissions"),
    ("admin:settings", "Manage system rules, limits, and settings"),
    ("admin:audit", "View system audit logs and security telemetry"),
]

DEFAULT_ROLES = {
    "admin": [p[0] for p in DEFAULT_PERMISSIONS],
    "analyst": ["scan:read", "scan:create", "blocking:manage", "reports:generate", "vendors:manage"],
    "viewer": ["scan:read"],
}


def bootstrap_system(db: Session) -> None:
    # 1. Permissions & Roles
    perm_map = {}
    for code, desc in DEFAULT_PERMISSIONS:
        perm = db.query(Permission).filter(Permission.code == code).first()
        if not perm:
            perm = Permission(code=code, description=desc)
            db.add(perm)
            db.flush()
        perm_map[code] = perm

    role_map = {}
    for role_name, perm_codes in DEFAULT_ROLES.items():
        role = db.query(Role).filter(Role.name == role_name).first()
        if not role:
            role = Role(name=role_name, description=f"System {role_name} role", is_system=True)
            db.add(role)
            db.flush()
        role_map[role_name] = role
        existing_rp = {rp.permission_id for rp in db.query(RolePermission).filter(RolePermission.role_id == role.id).all()}
        for code in perm_codes:
            p = perm_map[code]
            if p.id not in existing_rp:
                db.add(RolePermission(role_id=role.id, permission_id=p.id))

    db.commit()

    # 2. Default Admin & Standard Analyst Accounts (verified for immediate operational use)
    if not db.query(User).filter(User.email == "admin@aegisurl.io").first():
        db.add(
            User(
                email="admin@aegisurl.io",
                username="soc_admin",
                full_name="Principal Security Architect",
                password_hash=hash_password("Admin@Aegis2026!"),
                role_id=role_map["admin"].id,
                is_active=True,
                is_verified=True,
            )
        )
    if not db.query(User).filter(User.email == "analyst@aegisurl.io").first():
        db.add(
            User(
                email="analyst@aegisurl.io",
                username="soc_analyst",
                full_name="Threat Intelligence Analyst",
                password_hash=hash_password("Analyst@Aegis2026!"),
                role_id=role_map["analyst"].id,
                is_active=True,
                is_verified=True,
            )
        )
    db.commit()

    # 3. Seed 150 Classification Categories & Worldwide Security Vendors
    seed_categories(db)
    seed_vendors(db)

    # 4. Seed Default Blocking Rules & Safe Allowlist
    if db.query(BlockingRule).count() == 0:
        db.add_all([
            BlockingRule(
                name="Block Confirmed Malicious URLs",
                rule_type="malicious",
                match_pattern="*",
                action="block",
                priority=10,
                is_enabled=True,
                notes="Automatically blocks URLs confirmed malicious by vendor consensus or active IOC feeds.",
            ),
            BlockingRule(
                name="Block Phishing & Credential Theft",
                rule_type="phishing",
                match_pattern="*",
                action="block",
                priority=20,
                is_enabled=True,
                notes="Blocks phishing, spear phishing, credential theft, and fake login portals.",
            ),
            BlockingRule(
                name="Optional 18+ Adult & Restricted Content Filter",
                rule_type="adult_18_plus",
                match_pattern="*",
                action="block",
                priority=30,
                is_enabled=False,
                notes="Optional corporate policy rule for Group C Adult and Restricted Content.",
            ),
            BlockingRule(
                name="Warn on Suspicious Domains",
                rule_type="suspicious_domain",
                match_pattern="*",
                action="warn",
                priority=80,
                is_enabled=True,
                notes="Flags suspicious domains with elevated risk scores for analyst review.",
            ),
        ])
        db.commit()

    if db.query(AllowlistEntry).count() == 0:
        db.add(
            AllowlistEntry(
                pattern="iana.org",
                entry_type="domain",
                reason="Core internet standards authority",
                is_override=False,
            )
        )
        db.commit()

    # 5. Seed Baseline Threat Intelligence IOC Indicators (for deterministic threat matching)
    if db.query(ThreatIntelligence).count() == 0:
        db.add_all([
            ThreatIntelligence(
                indicator="testsafebrowsing.appspot.com",
                indicator_type="domain",
                threat_type="phishing",
                severity="high",
                confidence=95.0,
                source="Google Safe Browsing Test Fixture",
                tags=["test-ioc", "phishing"],
                description="Official Safe Browsing phishing test domain.",
            ),
            ThreatIntelligence(
                indicator="malware.testing.google.test",
                indicator_type="domain",
                threat_type="malware",
                severity="critical",
                confidence=98.0,
                source="Threat Intelligence Baseline Feed",
                tags=["test-ioc", "malware"],
                description="Standardized malware test indicator.",
            ),
            ThreatIntelligence(
                indicator="amtso.org",
                indicator_type="domain",
                threat_type="phishing",
                severity="medium",
                confidence=70.0,
                source="AMTSO Security Test Feed",
                tags=["security-testing"],
                description="Anti-Malware Testing Standards Organization test indicator.",
            ),
        ])
        db.commit()

    # 6. Seed Default System Settings & Rules/Limits
    default_settings = [
        ("bulk_max_rows", {"value": 5000}, "limits", "Maximum URLs allowed in a single bulk submission"),
        ("upload_max_mb", {"value": 10}, "limits", "Maximum upload file size in MB for CSV/TXT/XLSX"),
        ("cache_ttl_seconds", {"value": 3600}, "performance", "Reputation cache TTL in seconds"),
        ("live_network_inspection", {"value": True}, "scanner", "Enable SSRF-safe live DNS, TLS, and HTTP metadata inspection"),
        ("live_vendor_queries", {"value": True}, "vendors", "Enable live queries to configured URL reputation vendors"),
        ("auto_block_threshold", {"value": 75}, "blocking", "Minimum risk score threshold for automatic block recommendations"),
    ]
    for k, val, cat, desc in default_settings:
        if not db.query(SystemSetting).filter(SystemSetting.key == k).first():
            db.add(SystemSetting(key=k, value=val, category=cat, description=desc))
    db.commit()
