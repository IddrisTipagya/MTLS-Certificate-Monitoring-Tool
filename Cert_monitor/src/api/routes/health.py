from fastapi import APIRouter
from sqlalchemy import text
from src.database import connection

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    db_status = "ok"
    try:
        with connection.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    return {
        "status": "ok" if db_status == "ok" else "degraded",
        "database": db_status,
    }
