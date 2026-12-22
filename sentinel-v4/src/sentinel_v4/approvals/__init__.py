"""Human-in-the-loop approval management for Sentinel V4."""

from sentinel_v4.approvals.approval_manager import (
    ApprovalAuditError,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    InMemoryApprovalManager,
    InvalidApprovalTransitionError,
)
from sentinel_v4.approvals.sqlite_approval_manager import (
    ApprovalPersistenceError,
    SQLiteApprovalManager,
)

__all__ = [
    "ApprovalAuditError",
    "ApprovalError",
    "ApprovalExpiredError",
    "ApprovalNotFoundError",
    "ApprovalPersistenceError",
    "InMemoryApprovalManager",
    "InvalidApprovalTransitionError",
    "SQLiteApprovalManager",
]
