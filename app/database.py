from sqlalchemy import create_engine, or_
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    import models

    result = (
        db.query(
            models.ScanResult.id,
            models.ScanResult.title,
            models.ScanResult.description,
            models.ScanResult.severity,
            models.ScanResult.status,
            models.ScanResult.cve_id,
            models.ScanResult.affected_component,
            models.ScanResult.owner_id,
            models.ScanResult.created_at,
        )
        .filter(
            models.ScanResult.owner_id == owner_id,
            or_(
                models.ScanResult.title.contains(query, autoescape=True),
                models.ScanResult.description.contains(query, autoescape=True),
                models.ScanResult.cve_id.contains(query, autoescape=True),
            ),
        )
        .all()
    )
    return [dict(row._mapping) for row in result]
