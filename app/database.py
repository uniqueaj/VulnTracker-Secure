from sqlalchemy import create_engine, or_
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    """Search only the authenticated owner's records using bound ORM parameters."""
    import models

    pattern = f"%{query}%"
    rows = (
        db.query(models.ScanResult)
        .filter(
            models.ScanResult.owner_id == owner_id,
            or_(
                models.ScanResult.title.ilike(pattern),
                models.ScanResult.description.ilike(pattern),
                models.ScanResult.cve_id.ilike(pattern),
            ),
        )
        .order_by(models.ScanResult.created_at.desc())
        .limit(100)
        .all()
    )
    return [
        {
            "id": row.id,
            "title": row.title,
            "description": row.description,
            "severity": row.severity,
            "status": row.status,
            "cve_id": row.cve_id,
            "affected_component": row.affected_component,
            "owner_id": row.owner_id,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]
