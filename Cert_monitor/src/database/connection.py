"""Database engine and sessions. DATABASE_URL picks SQLite (default) or MySQL."""
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from src.config.settings import get_settings, resolve_path
from src.database.models import Base


def _make_engine(url: str):
    """Create the SQLAlchemy engine with the right options for the backend."""
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        db_file = parsed.database
        if db_file and db_file != ":memory:":
            # ./data/x.db means "inside the project", whatever folder we start from.
            db_path = resolve_path(db_file)
            db_path.parent.mkdir(parents=True, exist_ok=True)  # create ./data/
            parsed = parsed.set(database=str(db_path))
        # FastAPI may use the connection from another thread. Allow that.
        return create_engine(parsed, connect_args={"check_same_thread": False})
    # MySQL and others: test the connection before use and recycle stale ones.
    return create_engine(url, pool_pre_ping=True, pool_recycle=1800)


engine = _make_engine(get_settings().database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db() -> None:
    """Create missing tables. Safe to run every start: it never deletes data.

    Note: it does not add new columns to tables that already exist.
    If you upgrade an old MySQL database, add the `source` column by hand.
    """
    Base.metadata.create_all(bind=engine)


def get_db():
    """FastAPI dependency: one session per request, always closed."""
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()
