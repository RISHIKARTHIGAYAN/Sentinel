"""SQLite persistence and tamper-evident audit logging for Sentinel V4."""

from sentinel_v4.persistence.audit_logger import (
    GENESIS_HASH,
    AuditChainVerification,
    AuditPersistenceError,
    SQLiteAuditLogger,
)
from sentinel_v4.persistence.database import (
    DATABASE_SIDECAR_SUFFIXES,
    SCHEMA_VERSION,
    DatabaseCorruptionError,
    DatabaseError,
    MigrationError,
    SQLiteDatabase,
    migrate_database_file,
)

__all__ = [
    "AuditChainVerification",
    "AuditPersistenceError",
    "DATABASE_SIDECAR_SUFFIXES",
    "DatabaseCorruptionError",
    "DatabaseError",
    "GENESIS_HASH",
    "MigrationError",
    "SCHEMA_VERSION",
    "SQLiteAuditLogger",
    "SQLiteDatabase",
    "migrate_database_file",
]
