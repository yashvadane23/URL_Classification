from app.services.celery_app import celery_app
from app.services.bulk_service import process_bulk_job_sync


@celery_app.task(name="aegis.process_bulk_job", bind=True, max_retries=2)
def process_bulk_job_task(self, job_id: int, run_live_network: bool = True):
    process_bulk_job_sync(job_id, run_live_network=run_live_network)
    return {"job_id": job_id, "status": "finished"}
