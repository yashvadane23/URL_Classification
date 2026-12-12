from typing import Any
from sqlalchemy.orm import Session
from app.models.operations import SystemSetting


def get_runtime_setting(db: Session, key: str, default: Any) -> Any:
    """Reads a persisted SystemSetting value from DB with safe fallback to default."""
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if not row or row.value is None:
        return default
    if isinstance(row.value, dict) and "value" in row.value:
        return row.value["value"]
    return row.value
