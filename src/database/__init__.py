"""Database repository abstraction supporting SQLite WAL and future PostgreSQL backends."""

from src.database.repository import AuditRepository
from src.database.sqlite_repo import SQLiteAuditRepository

__all__ = ["AuditRepository", "SQLiteAuditRepository"]
