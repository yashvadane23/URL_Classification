import csv
import io
import logging
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import openpyxl
from openpyxl.utils.exceptions import InvalidFileException
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.redis_client import cache_manager
from app.models.operations import BackgroundJob, BulkJobItem
from app.services.scan_service import execute_url_scan
from app.services.settings_helper import get_runtime_setting
from app.services.url_processor import validate_and_normalize_url

logger = logging.getLogger("aegis.bulk")
settings = get_settings()
_LOCAL_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aegis-bulk")

_HEADER_NAMES = {"url", "urls", "link", "links", "target", "targets", "domain", "domains", "website"}


def _detect_url_column(header_row: tuple | list) -> int:
    for idx, cell in enumerate(header_row):
        val = str(cell or "").strip().lstrip("\ufeff").lower()
        if val in _HEADER_NAMES:
            return idx
    return 0


def extract_urls_from_bytes(
    filename: str,
    raw_bytes: bytes,
    max_bytes: Optional[int] = None,
    max_rows: Optional[int] = None,
) -> Tuple[str, List[str]]:
    effective_max_bytes = max_bytes or settings.UPLOAD_MAX_BYTES
    effective_max_rows = max_rows or settings.BULK_MAX_ROWS
    if len(raw_bytes) > effective_max_bytes:
        raise ValueError(f"Uploaded file exceeds {max(1, effective_max_bytes // (1024 * 1024))} MB limit")
    if not raw_bytes:
        raise ValueError("Uploaded file is empty")

    lower = (filename or "").lower()
    urls: List[str] = []

    if lower.endswith(".xlsx"):
        source_type = "xlsx"
        try:
            wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
        except (zipfile.BadZipFile, InvalidFileException, Exception) as exc:
            raise ValueError(f"Malformed or unreadable XLSX file: {exc}") from exc

        try:
            ws = wb.active
            if ws is None:
                raise ValueError("XLSX workbook contains no active worksheet")
            url_col = 0
            for row_idx, row in enumerate(ws.iter_rows(values_only=True)):
                if not row:
                    continue
                if row_idx == 0:
                    first_cell = str(row[0] or "").strip().lstrip("\ufeff").lower()
                    url_col = _detect_url_column(row)
                    header_cell = str(row[url_col] or "").strip().lstrip("\ufeff").lower()
                    if header_cell in _HEADER_NAMES or first_cell in _HEADER_NAMES:
                        continue
                cell_val = row[url_col] if url_col < len(row) else None
                cell = str(cell_val or "").strip()
                urls.append(cell)
        finally:
            wb.close()

    elif lower.endswith(".csv"):
        source_type = "csv"
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.reader(io.StringIO(text))
        url_col = 0
        for row_idx, row in enumerate(reader):
            if not row:
                continue
            if row_idx == 0:
                url_col = _detect_url_column(row)
                header_cell = str(row[url_col] or "").strip().lower()
                if header_cell in _HEADER_NAMES:
                    continue
            cell_val = row[url_col] if url_col < len(row) else ""
            urls.append(str(cell_val or "").strip())

    elif lower.endswith(".txt"):
        source_type = "txt"
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        for line in text.splitlines():
            line_s = line.strip()
            if line_s.startswith("#"):
                continue
            urls.append(line_s)
    else:
        raise ValueError("Unsupported file extension. Only .txt, .csv, and .xlsx are allowed.")

    non_empty = [u for u in urls if u]
    if not non_empty:
        raise ValueError("No URLs found in uploaded file")
    if len(non_empty) > effective_max_rows:
        raise ValueError(f"Bulk submission exceeds limit of {effective_max_rows} rows")

    return source_type, urls


def analyze_bulk_input(urls: List[str], max_rows: Optional[int] = None) -> Dict[str, Any]:
    """
    Validates raw bulk URL lines before or during job creation.
    Counts total non-empty entries, empty lines, valid unique URLs, invalid URLs, and duplicates.
    """
    effective_max = max_rows or settings.BULK_MAX_ROWS
    empty_lines = 0
    seen_hashes = set()
    valid_items: List[Dict[str, Any]] = []
    invalid_items: List[Dict[str, Any]] = []
    duplicate_items: List[Dict[str, Any]] = []

    non_empty_count = 0
    for idx, raw in enumerate(urls, start=1):
        raw_clean = (raw or "").strip()
        if not raw_clean:
            empty_lines += 1
            continue
        non_empty_count += 1
        try:
            info = validate_and_normalize_url(raw_clean)
            if info.url_hash in seen_hashes:
                duplicate_items.append({
                    "row": idx,
                    "raw_url": raw_clean,
                    "normalized_url": info.normalized_url,
                })
            else:
                seen_hashes.add(info.url_hash)
                valid_items.append({
                    "row": idx,
                    "raw_url": raw_clean,
                    "normalized_url": info.normalized_url,
                })
        except ValueError as exc:
            invalid_items.append({
                "row": idx,
                "raw_url": raw_clean,
                "reason": str(exc),
            })

    if non_empty_count > effective_max:
        raise ValueError(f"Row count {non_empty_count} exceeds configured limit ({effective_max})")

    return {
        "total_lines": len(urls),
        "empty_lines": empty_lines,
        "total_submitted": non_empty_count,
        "valid_count": len(valid_items),
        "invalid_count": len(invalid_items),
        "duplicate_count": len(duplicate_items),
        "invalid_preview": invalid_items[:50],
        "duplicate_preview": duplicate_items[:50],
        "valid_preview": valid_items[:50],
    }


def create_bulk_job(
    db: Session,
    *,
    urls: List[str],
    title: str,
    source_type: str,
    source_filename: Optional[str],
    user_id: Optional[int],
    run_live_network: bool = True,
) -> BackgroundJob:
    max_rows = int(get_runtime_setting(db, "bulk_max_rows", settings.BULK_MAX_ROWS) or settings.BULK_MAX_ROWS)
    non_empty_urls = [(idx, (u or "").strip()) for idx, u in enumerate(urls, start=1) if (u or "").strip()]
    if not non_empty_urls:
        raise ValueError("No non-empty URLs provided")
    if len(non_empty_urls) > max_rows:
        raise ValueError(f"Row count {len(non_empty_urls)} exceeds configured limit ({max_rows})")

    job = BackgroundJob(
        job_type="bulk_url_scan",
        title=(title or "").strip() or "Bulk URL Analysis",
        source_type=source_type,
        source_filename=source_filename,
        status="queued",
        total_items=len(non_empty_urls),
        created_by=user_id,
    )
    db.add(job)
    db.flush()

    seen_hashes = set()
    dup_count = 0
    init_fail_count = 0
    pending_count = 0

    for row_num, (_, raw_clean) in enumerate(non_empty_urls, start=1):
        norm_url = None
        item_status = "pending"
        err_msg = None
        try:
            info = validate_and_normalize_url(raw_clean)
            norm_url = info.normalized_url
            if info.url_hash in seen_hashes:
                item_status = "skipped_duplicate"
                dup_count += 1
            else:
                seen_hashes.add(info.url_hash)
                pending_count += 1
        except ValueError as exc:
            item_status = "failed"
            err_msg = str(exc)
            init_fail_count += 1

        db.add(
            BulkJobItem(
                job_id=job.id,
                row_number=row_num,
                raw_url=raw_clean,
                normalized_url=norm_url,
                status=item_status,
                error_message=err_msg,
                processed_at=datetime.now(timezone.utc) if item_status != "pending" else None,
            )
        )

    job.duplicate_count = dup_count
    job.failure_count = init_fail_count
    job.processed_items = dup_count + init_fail_count
    if pending_count == 0:
        job.status = "completed"
        job.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)

    if pending_count > 0:
        dispatch_bulk_job(job.id, run_live_network=run_live_network)
    return job


def _scan_single_bulk_item(
    item_id: int,
    target_url: str,
    user_id: Optional[int],
    job_id: int,
    run_live_network: bool,
) -> Tuple[int, str, Optional[int], Optional[str]]:
    """Worker function using an isolated DB session per item."""
    worker_db = SessionLocal()
    try:
        scan_res = execute_url_scan(
            worker_db,
            target_url,
            user_id=user_id,
            bulk_job_id=job_id,
            use_cache=False,
            run_live_network=run_live_network,
        )
        return item_id, "completed", int(scan_res["id"]), None
    except Exception as exc:
        worker_db.rollback()
        logger.warning("Bulk job %s item %s failed for %s: %s", job_id, item_id, target_url, exc)
        return item_id, "failed", None, str(exc)[:500]
    finally:
        worker_db.close()


def _recompute_job_counts(db: Session, job: BackgroundJob) -> None:
    items = db.query(BulkJobItem).filter(BulkJobItem.job_id == job.id).all()
    job.total_items = len(items)
    job.success_count = sum(1 for it in items if it.status == "completed")
    job.failure_count = sum(1 for it in items if it.status == "failed")
    job.duplicate_count = sum(1 for it in items if it.status == "skipped_duplicate")
    job.processed_items = sum(
        1 for it in items if it.status in ("completed", "failed", "skipped_duplicate", "cancelled")
    )


def process_bulk_job_sync(job_id: int, run_live_network: bool = True, batch_size: int = 8) -> None:
    db = SessionLocal()
    try:
        job = db.query(BackgroundJob).filter(BackgroundJob.id == job_id).first()
        if not job:
            return
        if job.cancel_requested:
            pending_items = (
                db.query(BulkJobItem)
                .filter(BulkJobItem.job_id == job_id, BulkJobItem.status == "pending")
                .all()
            )
            now = datetime.now(timezone.utc)
            for item in pending_items:
                item.status = "cancelled"
                item.processed_at = now
            _recompute_job_counts(db, job)
            job.status = "cancelled"
            job.completed_at = now
            db.commit()
            return

        job.status = "processing"
        if not job.started_at:
            job.started_at = datetime.now(timezone.utc)
        _recompute_job_counts(db, job)
        db.commit()

        pending_items = (
            db.query(BulkJobItem)
            .filter(BulkJobItem.job_id == job_id, BulkJobItem.status == "pending")
            .order_by(BulkJobItem.row_number.asc())
            .all()
        )

        # Controlled batch processing with bounded concurrency
        is_sqlite = db.bind is not None and db.bind.dialect.name == "sqlite"
        max_workers = 2 if is_sqlite else 4

        for start in range(0, len(pending_items), batch_size):
            db.expire(job)
            db.refresh(job)
            if job.cancel_requested:
                now = datetime.now(timezone.utc)
                for rem in pending_items[start:]:
                    rem.status = "cancelled"
                    rem.processed_at = now
                break

            batch = pending_items[start : start + batch_size]
            if run_live_network and len(batch) > 1:
                with ThreadPoolExecutor(max_workers=min(max_workers, len(batch))) as pool:
                    futures = [
                        pool.submit(
                            _scan_single_bulk_item,
                            it.id,
                            it.normalized_url or it.raw_url,
                            job.created_by,
                            job.id,
                            run_live_network,
                        )
                        for it in batch
                    ]
                    results_map = {}
                    for fut in as_completed(futures):
                        iid, st, sid, err = fut.result()
                        results_map[iid] = (st, sid, err)

                now = datetime.now(timezone.utc)
                for it in batch:
                    st, sid, err = results_map[it.id]
                    it.status = st
                    it.scan_id = sid
                    it.error_message = err
                    it.processed_at = now
            else:
                for it in batch:
                    db.expire(job)
                    db.refresh(job)
                    if job.cancel_requested:
                        it.status = "cancelled"
                        it.processed_at = datetime.now(timezone.utc)
                        continue
                    try:
                        scan_res = execute_url_scan(
                            db,
                            it.normalized_url or it.raw_url,
                            user_id=job.created_by,
                            bulk_job_id=job.id,
                            use_cache=False,
                            run_live_network=run_live_network,
                        )
                        it.status = "completed"
                        it.scan_id = scan_res["id"]
                        it.error_message = None
                    except Exception as exc:
                        db.rollback()
                        it.status = "failed"
                        it.error_message = str(exc)[:500]
                    it.processed_at = datetime.now(timezone.utc)

            _recompute_job_counts(db, job)
            db.commit()

        db.expire(job)
        db.refresh(job)
        _recompute_job_counts(db, job)
        job.status = "cancelled" if job.cancel_requested else "completed"
        job.completed_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:
        logger.exception("Fatal error in bulk job %s: %s", job_id, exc)
        db.rollback()
        job = db.query(BackgroundJob).filter(BackgroundJob.id == job_id).first()
        if job:
            job.status = "failed"
            job.error_summary = str(exc)[:500]
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()


def dispatch_bulk_job(job_id: int, run_live_network: bool = True) -> str:
    """Dispatches via Celery when Redis is active, inline on Vercel serverless, or local ThreadPool."""
    if cache_manager.redis_connected:
        try:
            from app.services.tasks import celery_app, process_bulk_job_task
            insp = celery_app.control.inspect(timeout=0.5)
            active_workers = insp.ping() if insp else None
            if active_workers:
                res = process_bulk_job_task.delay(job_id, run_live_network)
                return f"celery:{res.id}"
        except Exception:
            pass

    if settings.is_vercel:
        process_bulk_job_sync(job_id, run_live_network=run_live_network)
        return "serverless-inline"

    _LOCAL_EXECUTOR.submit(process_bulk_job_sync, job_id, run_live_network)
    return f"local-async:{threading.get_ident()}"


def retry_failed_bulk_items(db: Session, job_id: int, run_live_network: bool = True) -> BackgroundJob:
    job = db.query(BackgroundJob).filter(BackgroundJob.id == job_id).first()
    if not job:
        raise ValueError("Bulk job not found")

    retryable_items = (
        db.query(BulkJobItem)
        .filter(BulkJobItem.job_id == job_id, BulkJobItem.status.in_(["failed", "cancelled"]))
        .all()
    )
    if not retryable_items:
        raise ValueError("No failed or cancelled items to retry")

    retried_valid = 0
    for item in retryable_items:
        try:
            info = validate_and_normalize_url(item.raw_url)
            item.normalized_url = info.normalized_url
            item.status = "pending"
            item.error_message = None
            item.processed_at = None
            retried_valid += 1
        except ValueError as exc:
            item.status = "failed"
            item.error_message = str(exc)

    _recompute_job_counts(db, job)
    job.cancel_requested = False
    job.error_summary = None
    if retried_valid > 0:
        job.status = "queued"
        job.completed_at = None
    else:
        job.status = "completed"
        job.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)

    if retried_valid > 0:
        dispatch_bulk_job(job.id, run_live_network=run_live_network)
    return job
