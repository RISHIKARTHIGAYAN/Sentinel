"""Secure local CLI for provisioning and managing Sentinel V4 dashboard accounts."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import getpass
from pathlib import Path
import sys

from sentinel_v4.api.accounts import (
    AccountError,
    create_account,
    deactivate_account,
    reset_account_password,
)
from sentinel_v4.config import SentinelConfig
from sentinel_v4.persistence import SQLiteAuditLogger, SQLiteDatabase


def run_cli(
    argv: list[str] | None = None,
    *,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
) -> int:
    """Interactive hidden-input CLI for account provisioning. Never accepts passwords as args."""
    parser = argparse.ArgumentParser(
        prog="python -m sentinel_v4.api.provision",
        description="Provision Sentinel V4 browser accounts (hidden terminal password input).",
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="create",
        choices=["create", "reset-password", "deactivate"],
        help="Account administration action (default: create)",
    )
    parser.add_argument(
        "--role",
        choices=["proposer", "approver"],
        default=None,
        help="Account role for creation ('proposer' or 'approver')",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=None,
        help="Optional SQLite database path (defaults to SentinelConfig.db_path)",
    )
    args = parser.parse_args(argv)

    cfg = SentinelConfig(db_path=args.db_path) if args.db_path else SentinelConfig()
    db = SQLiteDatabase(cfg.db_path)
    db.initialize()
    audit_logger = SQLiteAuditLogger(db)

    try:
        username = input_fn("Username: ").strip()
        if args.action == "create":
            role = args.role or input_fn("Role (proposer/approver): ").strip().lower()
            password = getpass_fn("Password: ")
            confirm = getpass_fn("Confirm password: ")
            if password != confirm:
                print("Error: Passwords do not match.", file=sys.stderr)
                return 1
            account = create_account(
                db,
                audit_logger,
                username=username,
                password=password,
                role=role,
            )
            print(
                f"Provisioned account: user_id={account.user_id} "
                f"username={account.username} role={account.role}"
            )
            return 0

        if args.action == "reset-password":
            password = getpass_fn("New password: ")
            confirm = getpass_fn("Confirm new password: ")
            if password != confirm:
                print("Error: Passwords do not match.", file=sys.stderr)
                return 1
            account = reset_account_password(
                db,
                audit_logger,
                username=username,
                new_password=password,
            )
            print(f"Password reset for username={account.username} (user_id={account.user_id})")
            return 0

        deactivate_account(db, audit_logger, username=username)
        print(f"Deactivated account: username={username.lower()}")
        return 0
    except AccountError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(run_cli())
