import csv
import io
import json
import os
import sys
import time
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

os.environ["DATABASE_URL"] = "sqlite:///./data/test_bulk_aegis.db"
os.environ["APP_ENV"] = "development"
os.environ["RATE_LIMIT_REQUESTS_PER_MINUTE"] = "5000"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "200"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.database import Base, SessionLocal, engine
from app.main import app
from app.models.operations import BackgroundJob, BulkJobItem
from app.services.bootstrap_service import bootstrap_system
from app.services.bulk_service import process_bulk_job_sync


@pytest.fixture(scope="module")
def client():
    test_db = Path("./data/test_bulk_aegis.db")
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


def _auth_headers(client: TestClient) -> dict:
    resp = client.post("/api/v1/auth/login", json={"email": "admin@aegisurl.io", "password": "Admin@Aegis2026!"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _wait_job(client: TestClient, headers: dict, job_id: int, timeout_s: float = 20.0) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        detail = client.get(f"/api/v1/bulk/jobs/{job_id}", headers=headers).json()
        if detail["job"]["status"] in ("completed", "cancelled", "failed"):
            return detail
        time.sleep(0.15)
    return client.get(f"/api/v1/bulk/jobs/{job_id}", headers=headers).json()


def test_bulk_validate_text_empty_invalid_and_duplicates(client: TestClient):
    headers = _auth_headers(client)
    res = client.post(
        "/api/v1/bulk/validate",
        headers=headers,
        json={
            "urls": [
                "",
                "   ",
                "https://github.com",
                "https://github.com/",
                "ftp://bad-scheme.example.com",
                "not a valid host",
                "http://paypa1-security.xyz/login?a=1&b=2",
            ]
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["empty_lines"] == 2
    assert data["total_submitted"] == 5
    assert data["valid_count"] == 2
    assert data["duplicate_count"] == 1
    assert data["invalid_count"] == 2


def test_bulk_validate_and_upload_txt_csv_xlsx_and_malformed_files(client: TestClient):
    headers = _auth_headers(client)

    # 1. Malformed XLSX must return clean 400 (never 500)
    bad_xlsx = client.post(
        "/api/v1/bulk/validate-file",
        headers=headers,
        files={"file": ("corrupt.xlsx", b"not-a-valid-zip-xlsx-stream", "application/octet-stream")},
    )
    assert bad_xlsx.status_code == 400

    # 2. Unsupported extension -> 400
    bad_ext = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("bad.exe", b"MZ", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # 3. Empty TXT -> 400
    empty_txt = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("empty.txt", b"\n  \n# comment only\n", "text/plain")},
    )
    assert empty_txt.status_code == 400

    # 4. Multi-column CSV with UTF-8 BOM + duplicate + invalid URL
    csv_buf = io.StringIO()
    w = csv.writer(csv_buf)
    w.writerow(["id", "url", "note"])
    w.writerow(["1", "https://wikipedia.org", "trusted"])
    w.writerow(["2", "https://wikipedia.org/", "duplicate"])
    w.writerow(["3", "ftp://invalid.tld", "invalid scheme"])
    w.writerow(["4", "http://testsafebrowsing.appspot.com/login?x=1&y=2", "phish fixture"])
    csv_bytes = ("\ufeff" + csv_buf.getvalue()).encode("utf-8")

    val_csv = client.post(
        "/api/v1/bulk/validate-file",
        headers=headers,
        files={"file": ("batch.csv", csv_bytes, "text/csv")},
    )
    assert val_csv.status_code == 200
    assert val_csv.json()["valid_count"] == 2
    assert val_csv.json()["duplicate_count"] == 1
    assert val_csv.json()["invalid_count"] == 1

    up_csv = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("batch.csv", csv_bytes, "text/csv")},
        data={"title": "BOM Multi-Col CSV", "run_live_network": "false"},
    )
    assert up_csv.status_code == 200
    job_id = up_csv.json()["id"]
    detail = _wait_job(client, headers, job_id)
    assert detail["job"]["status"] == "completed"
    assert detail["job"]["success_count"] == 2
    assert detail["job"]["duplicate_count"] == 1
    assert detail["job"]["failure_count"] == 1
    assert detail["job"]["remaining_items"] == 0

    # Verify individual result enrichment (category, confidence, evidence, threat level)
    completed = [it for it in detail["items"] if it["status"] == "completed"]
    assert len(completed) == 2
    for it in completed:
        sc = it["scan_summary"]
        assert sc["primary_category_name"]
        assert sc["risk_level"]
        assert sc["confidence_score"] > 0
        assert len(sc["evidence"]) >= 1

    # 5. TXT upload
    txt_bytes = b"https://python.org\nhttps://github.com\n"
    up_txt = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("urls.txt", txt_bytes, "text/plain")},
        data={"title": "TXT Batch", "run_live_network": "false"},
    )
    assert up_txt.status_code == 200
    txt_detail = _wait_job(client, headers, up_txt.json()["id"])
    assert txt_detail["job"]["success_count"] == 2

    # 6. XLSX upload with URL in 2nd column
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["label", "target"])
    ws.append(["docs", "https://mozilla.org"])
    ws.append(["phish", "http://paypa1-verify.xyz"])
    x_io = io.BytesIO()
    wb.save(x_io)
    up_xlsx = client.post(
        "/api/v1/bulk/upload",
        headers=headers,
        files={"file": ("targets.xlsx", x_io.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        data={"title": "XLSX Multi-Col Batch", "run_live_network": "false"},
    )
    assert up_xlsx.status_code == 200
    xlsx_detail = _wait_job(client, headers, up_xlsx.json()["id"])
    assert xlsx_detail["job"]["success_count"] == 2


def test_bulk_search_filter_sort_pagination_and_reports(client: TestClient):
    headers = _auth_headers(client)
    urls = [f"https://example-{i}.org/path?a={i}&b=test" for i in range(1, 41)]
    urls[5] = "http://testsafebrowsing.appspot.com/phish?u=1&v=2"
    sub = client.post(
        "/api/v1/bulk/submit",
        headers=headers,
        json={"title": "40-URL Batch", "urls": urls, "run_live_network": False},
    )
    assert sub.status_code == 200
    job_id = sub.json()["id"]
    detail = _wait_job(client, headers, job_id, timeout_s=30.0)
    assert detail["job"]["status"] == "completed"
    assert detail["job"]["success_count"] == 40

    # Pagination
    p1 = client.get(f"/api/v1/bulk/jobs/{job_id}?page=1&page_size=15", headers=headers).json()
    p3 = client.get(f"/api/v1/bulk/jobs/{job_id}?page=3&page_size=15", headers=headers).json()
    assert len(p1["items"]) == 15
    assert len(p3["items"]) == 10
    assert p1["total_pages"] == 3

    # Filter by verdict=malicious & sorting
    mal = client.get(
        f"/api/v1/bulk/jobs/{job_id}?verdict=malicious&sort_by=risk_score&sort_dir=desc",
        headers=headers,
    ).json()
    assert mal["total_items_matched"] >= 1
    assert mal["items"][0]["scan_summary"]["verdict_status"] == "malicious"

    # Search by query
    sq = client.get(f"/api/v1/bulk/jobs/{job_id}?q=example-27", headers=headers).json()
    assert sq["total_items_matched"] == 1

    # Export all 4 formats and verify ALL 40 processed URLs are included (PDF includes '&' safely!)
    for fmt in ("csv", "xlsx", "json", "pdf"):
        rep = client.post(
            "/api/v1/reports/generate",
            headers=headers,
            json={"title": f"Bulk 40 {fmt}", "scope": "bulk", "format": fmt, "bulk_job_id": job_id},
        )
        assert rep.status_code == 201, rep.text
        assert rep.json()["summary_stats"]["total_urls_analyzed"] == 40
        dl = client.get(f"/api/v1/reports/{rep.json()['id']}/download", headers=headers)
        assert dl.status_code == 200
        if fmt == "json":
            parsed = json.loads(dl.content)
            assert len(parsed["findings"]) == 40
        elif fmt == "csv":
            lines = dl.content.decode("utf-8").strip().splitlines()
            assert len(lines) == 41  # header + 40 rows
        elif fmt == "xlsx":
            wb = openpyxl.load_workbook(io.BytesIO(dl.content))
            assert wb["URL Findings"].max_row == 41
        elif fmt == "pdf":
            assert dl.content.startswith(b"%PDF")
            assert len(dl.content) > 4000


def test_bulk_cancel_preserves_completed_and_retry_resumes(client: TestClient):
    headers = _auth_headers(client)

    # Create a queued job directly in DB with 2 pending items and 1 pre-completed item,
    # set cancel_requested=True, and verify process_bulk_job_sync preserves completed & cancels pending.
    db = SessionLocal()
    job = BackgroundJob(
        job_type="bulk_url_scan",
        title="Cancel & Retry Test",
        source_type="text",
        status="queued",
        total_items=3,
        cancel_requested=True,
    )
    db.add(job)
    db.flush()
    db.add_all([
        BulkJobItem(job_id=job.id, row_number=1, raw_url="https://github.com", normalized_url="https://github.com/", status="completed"),
        BulkJobItem(job_id=job.id, row_number=2, raw_url="https://python.org", normalized_url="https://python.org/", status="pending"),
        BulkJobItem(job_id=job.id, row_number=3, raw_url="https://wikipedia.org", normalized_url="https://wikipedia.org/", status="pending"),
    ])
    db.commit()
    jid = job.id
    db.close()

    process_bulk_job_sync(jid, run_live_network=False)
    after_cancel = client.get(f"/api/v1/bulk/jobs/{jid}", headers=headers).json()
    assert after_cancel["job"]["status"] == "cancelled"
    assert after_cancel["job"]["success_count"] == 1
    assert [it["status"] for it in after_cancel["items"]] == ["completed", "cancelled", "cancelled"]

    # Retry cancelled items via API
    retry_resp = client.post(f"/api/v1/bulk/jobs/{jid}/retry?run_live_network=false", headers=headers)
    assert retry_resp.status_code == 200
    after_retry = _wait_job(client, headers, jid)
    assert after_retry["job"]["status"] == "completed"
    assert after_retry["job"]["success_count"] == 3
    assert after_retry["job"]["remaining_items"] == 0
