import csv
import io
import os
import sys
import time
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

os.environ["DATABASE_URL"] = "sqlite:///./data/test_aegis_url.db"
os.environ["APP_ENV"] = "development"
os.environ["RATE_LIMIT_REQUESTS_PER_MINUTE"] = "2000"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "200"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.database import Base, SessionLocal, engine
from app.core.security import validate_url_ssrf
from app.main import app
from app.services.bootstrap_service import bootstrap_system
from app.services.url_processor import validate_and_normalize_url


@pytest.fixture(scope="module")
def client():
    test_db = Path("./data/test_aegis_url.db")
    if test_db.exists():
        test_db.unlink()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        bootstrap_system(db)
    finally:
        db.close()

    with TestClient(app) as c:
        yield c


def _login(client: TestClient, email: str, password: str) -> dict:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_unauthenticated_protection(client: TestClient):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["database"]["connected"] is True

    unauth = client.get("/api/v1/dashboard/summary")
    assert unauth.status_code == 401


def test_auth_lifecycle_register_verify_login_reset_logout(client: TestClient):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "tester@aegisurl.io",
            "username": "tester_user",
            "full_name": "QA Engineer",
            "password": "StrongPassword!123",
        },
    )
    assert reg.status_code == 201
    v_token = reg.json()["verification_token_preview"]
    assert v_token

    ver = client.post("/api/v1/auth/verify-email", json={"token": v_token})
    assert ver.status_code == 200

    headers = _login(client, "tester@aegisurl.io", "StrongPassword!123")
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["is_verified"] is True
    assert me.json()["role"] == "analyst"

    # Non-admin must be forbidden from admin user listing
    forbidden = client.get("/api/v1/admin/users", headers=headers)
    assert forbidden.status_code == 403

    out = client.post("/api/v1/auth/logout", headers=headers)
    assert out.status_code == 200

    # Revoked session must fail
    after = client.get("/api/v1/auth/me", headers=headers)
    assert after.status_code == 401


def test_simple_no_token_registration_and_password_reset(client: TestClient):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "simple_user@aegisurl.io",
            "username": "simple_user",
            "full_name": "Simple Analyst",
            "password": "InitialPass!123",
        },
    )
    assert reg.status_code == 201, reg.text
    data = reg.json()
    assert data["access_token"]
    assert data["user"]["is_verified"] is True

    # Instant authenticated profile call without verifying email token
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200
    assert me.json()["username"] == "simple_user"

    # Simple 1-step password reset using email + username
    reset = client.post(
        "/api/v1/auth/password-reset/simple",
        json={
            "email": "simple_user@aegisurl.io",
            "username": "simple_user",
            "new_password": "UpdatedPass!456",
        },
    )
    assert reset.status_code == 200, reset.text

    # Sign in with new password
    new_headers = _login(client, "simple_user@aegisurl.io", "UpdatedPass!456")
    assert "Authorization" in new_headers


def test_ssrf_protection_blocks_private_and_loopback():
    for bad in [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://192.168.1.10/",
        "http://localhost:8000/api/v1/health",
        "file:///etc/passwd",
    ]:
        safe, reason, _ = validate_url_ssrf(bad, resolve_dns=False)
        assert safe is False, f"Expected SSRF block for {bad}"
        assert reason


def test_url_normalization_and_typosquatting():
    info = validate_and_normalize_url("HTTP://PayPa1-Security.XYZ:80/login?redirect=http://evil.tld")
    assert info.normalized_url.startswith("http://paypa1-security.xyz/login")
    assert info.typosquat_target == "paypal.com"
    assert info.tld_reputation == "high_risk"
    assert "redirect" in info.suspicious_params


def test_all_150_categories_and_worldwide_vendors_seeded(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    cats = client.get("/api/v1/categories", headers=headers)
    assert cats.status_code == 200
    assert cats.json()["total"] == 150

    vendors = client.get("/api/v1/vendors", headers=headers)
    assert vendors.status_code == 200
    v_list = vendors.json()["vendors"]
    assert len(v_list) >= 120
    # Ensure non-URL physical/endpoint vendors are honestly separated
    hid = next(v for v in v_list if v["slug"] == "hid-global")
    assert hid["supports_url_reputation"] is False


def test_single_scan_classification_risk_and_cached_lookup_under_50ms(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    # Safe verified baseline domain (offline deterministic mode)
    safe_resp = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"url": "https://github.com/fastapi/fastapi", "use_cache": False, "run_live_network": False},
    )
    assert safe_resp.status_code == 200, safe_resp.text
    safe_data = safe_resp.json()
    assert safe_data["verdict_status"] == "safe"
    assert safe_data["risk_score"] < 20.0
    assert safe_data["primary_category"]["category_name"] == "Developer Tools"

    # Malicious IOC match + typosquatting
    mal_resp = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"url": "http://testsafebrowsing.appspot.com/login", "use_cache": False, "run_live_network": False},
    )
    assert mal_resp.status_code == 200
    mal_data = mal_resp.json()
    assert mal_data["verdict_status"] == "malicious"
    assert mal_data["risk_score"] >= 50.0
    assert mal_data["is_blocked"] is True
    assert len(mal_data["result"]["risk_reasons"]) >= 1

    # Unknown unverified domain must NOT be classified as safe
    unk_resp = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"url": "https://obscure-unverified-domain-99182.com/", "use_cache": False, "run_live_network": False},
    )
    assert unk_resp.status_code == 200
    assert unk_resp.json()["verdict_status"] != "safe"

    # Cached lookup performance check (<50ms)
    t0 = time.perf_counter()
    lk = client.get("/api/v1/scans/lookup?url=https://github.com/fastapi/fastapi", headers=headers)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert lk.status_code == 200
    assert lk.json()["found"] is True
    assert lk.json()["cache_hit"] is True
    assert elapsed_ms < 50.0


def test_blocking_rules_allowlist_override_and_extension_api(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    # Add custom blocklist entry
    bl = client.post(
        "/api/v1/blocking/blocklist",
        headers=headers,
        json={"pattern": "blocked-threat-example.com", "entry_type": "domain", "reason": "Test block"},
    )
    assert bl.status_code == 201

    ext_chk = client.get("/api/v1/blocking/extension/check?url=https://blocked-threat-example.com/phish")
    assert ext_chk.status_code == 200
    assert ext_chk.json()["is_blocked"] is True

    # Submit false positive & approve override
    fp = client.post(
        "/api/v1/blocking/false-positives",
        headers=headers,
        json={"url": "https://blocked-threat-example.com", "reason": "False alarm verification"},
    )
    assert fp.status_code == 201
    fp_id = fp.json()["id"]

    res = client.post(
        f"/api/v1/blocking/false-positives/{fp_id}/resolve",
        headers=headers,
        json={"status": "approved_override", "resolution_notes": "Verified safe partner"},
    )
    assert res.status_code == 200

    ext_after = client.get("/api/v1/blocking/extension/check?url=https://blocked-threat-example.com/phish")
    assert ext_after.status_code == 200
    assert ext_after.json()["is_blocked"] is False


def test_bulk_csv_xlsx_and_reports_generation(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    # CSV upload with duplicate
    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(["url"])
    writer.writerow(["https://python.org"])
    writer.writerow(["https://python.org"])
    writer.writerow(["http://paypa1-secure.xyz"])

    up = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("urls.csv", csv_buf.getvalue().encode("utf-8"), "text/csv")},
        data={"title": "Pytest CSV Bulk", "run_live_network": "false"},
    )
    assert up.status_code == 200, up.text
    job_id = up.json()["id"]
    assert up.json()["duplicate_count"] == 1

    # Wait briefly for async worker thread to finish 2 items
    for _ in range(30):
        detail = client.get(f"/api/v1/bulk/jobs/{job_id}", headers=headers).json()
        if detail["job"]["status"] == "completed":
            break
        time.sleep(0.2)
    assert detail["job"]["status"] == "completed"
    assert detail["job"]["success_count"] == 2

    # XLSX upload check
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["url"])
    ws.append(["https://wikipedia.org"])
    xlsx_io = io.BytesIO()
    wb.save(xlsx_io)
    up_xlsx = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("urls.xlsx", xlsx_io.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        data={"title": "Pytest XLSX Bulk", "run_live_network": "false"},
    )
    assert up_xlsx.status_code == 200

    # Generate PDF, XLSX, CSV, JSON reports and download them
    for fmt in ("pdf", "xlsx", "csv", "json"):
        rep = client.post(
            "/api/v1/reports/generate",
            headers=headers,
            json={"title": f"Test {fmt} Report", "scope": "consolidated", "format": fmt},
        )
        assert rep.status_code == 201, rep.text
        rep_id = rep.json()["id"]
        dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=headers)
        assert dl.status_code == 200
        assert len(dl.content) > 50


def test_admin_settings_audit_logs_and_vendor_secret_masking(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    # Configure VirusTotal test secret and ensure secret is NEVER exposed in response
    vt_list = client.get("/api/v1/vendors?q=VirusTotal", headers=headers).json()["vendors"]
    vt_id = vt_list[0]["id"]
    secret_val = "vt-super-secret-token-987654"
    cfg = client.put(
        f"/api/v1/vendors/{vt_id}/configure",
        headers=headers,
        json={"api_key": secret_val, "is_enabled": True},
    )
    assert cfg.status_code == 200
    assert secret_val not in cfg.text
    assert cfg.json()["integration"]["has_api_key"] is True
    assert "vt-" in cfg.json()["integration"]["masked_api_key"]

    audit = client.get("/api/v1/admin/audit-logs", headers=headers)
    assert audit.status_code == 200
    assert len(audit.json()) > 0


def test_password_reset_sessions_and_user_management(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    # User list & roles
    users = client.get("/api/v1/admin/users", headers=headers)
    assert users.status_code == 200
    assert any(u["email"] == "analyst@aegisurl.io" for u in users.json())

    # Password reset flow on tester_user created earlier
    req = client.post("/api/v1/auth/password-reset/request", json={"email": "tester@aegisurl.io"})
    assert req.status_code == 200
    reset_tok = req.json()["reset_token_preview"]
    assert reset_tok

    conf = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": reset_tok, "new_password": "NewStrongPassword!456"},
    )
    assert conf.status_code == 200

    # Login with new password and inspect personal sessions/history
    t_headers = _login(client, "tester@aegisurl.io", "NewStrongPassword!456")
    sess = client.get("/api/v1/auth/sessions", headers=t_headers)
    assert sess.status_code == 200
    assert len(sess.json()) >= 1
    hist = client.get("/api/v1/auth/login-history", headers=t_headers)
    assert hist.status_code == 200
    assert len(hist.json()) >= 1


def test_adult_18_blocking_exports_threats_categories_and_runtime_settings(client: TestClient):
    headers = _login(client, "admin@aegisurl.io", "Admin@Aegis2026!")

    # Custom category + rule
    cat_create = client.post(
        "/api/v1/categories",
        headers=headers,
        json={
            "name": "Enterprise Internal Portal",
            "group_code": "H",
            "group_name": "Technology and Infrastructure",
            "description": "Internal corporate SaaS applications.",
            "risk_weight": 5.0,
        },
    )
    assert cat_create.status_code == 201
    new_cat_id = cat_create.json()["id"]

    rule_create = client.post(
        "/api/v1/categories/rules",
        headers=headers,
        json={
            "category_id": new_cat_id,
            "rule_name": "Corp Intranet Rule",
            "match_field": "domain",
            "pattern": "corp-portal-example.com",
            "confidence_boost": 70.0,
        },
    )
    assert rule_create.status_code == 201

    # Enable Optional 18+ Adult Rule & test against an adult-classified URL
    rules = client.get("/api/v1/blocking/rules", headers=headers).json()
    adult_rule = next(r for r in rules if r["rule_type"] == "adult_18_plus")
    if not adult_rule["is_enabled"]:
        tog = client.patch(f"/api/v1/blocking/rules/{adult_rule['id']}/toggle", headers=headers)
        assert tog.status_code == 200
        assert tog.json()["is_enabled"] is True

    adult_scan = client.post(
        "/api/v1/scans",
        headers=headers,
        json={"url": "https://explicit-adult-casino-example.com/", "use_cache": False, "run_live_network": False},
    )
    assert adult_scan.status_code == 200
    assert adult_scan.json()["is_blocked"] is True

    # Evaluate endpoint must also honor category group_code / is_restricted
    ev = client.post(
        "/api/v1/blocking/evaluate",
        headers=headers,
        json={"url": "https://explicit-adult-casino-example.com/"},
    )
    assert ev.status_code == 200
    assert ev.json()["is_blocked"] is True

    # Exports (hosts, rpz, csv, json)
    for fmt in ("hosts", "rpz", "csv"):
        exp = client.get(f"/api/v1/blocking/export/dns-blocklist?format={fmt}", headers=headers)
        assert exp.status_code == 200
    exp_json = client.get("/api/v1/blocking/export/rules-json", headers=headers)
    assert exp_json.status_code == 200
    assert len(exp_json.json()["rules"]) >= 4

    # Threat IOC CRUD
    ioc = client.post(
        "/api/v1/threats/iocs",
        headers=headers,
        json={"indicator": "evil-c2-example.org", "indicator_type": "domain", "threat_type": "c2", "severity": "critical"},
    )
    assert ioc.status_code == 201
    assert client.get("/api/v1/threats/summary", headers=headers).status_code == 200
    assert client.delete(f"/api/v1/threats/iocs/{ioc.json()['id']}", headers=headers).status_code == 200

    # Invalid scan_id report should cleanly fail with 400 instead of generating an empty report
    bad_rep = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"title": "Missing scan", "scope": "individual", "format": "pdf", "scan_id": 999999},
    )
    assert bad_rep.status_code == 400

    # Runtime settings override check: temporarily lower bulk_max_rows to 2 and verify enforcement
    s_upd = client.put("/api/v1/admin/settings/bulk_max_rows", headers=headers, json={"value": 2})
    assert s_upd.status_code == 200
    over = client.post(
        "/api/v1/bulk/submit",
        headers=headers,
        json={"title": "Over limit", "urls": ["https://a.com", "https://b.com", "https://c.com"], "run_live_network": False},
    )
    assert over.status_code == 400
    client.put("/api/v1/admin/settings/bulk_max_rows", headers=headers, json={"value": 5000})

    # IP Intelligence & Cache flush
    ip_res = client.post("/api/v1/intelligence/ip", headers=headers, json={"ip_address": "127.0.0.1"})
    assert ip_res.status_code == 200
    assert ip_res.json()["is_private"] is True

    flush = client.post("/api/v1/admin/cache/flush", headers=headers)
    assert flush.status_code == 200
