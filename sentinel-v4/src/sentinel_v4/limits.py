"""Deterministic resource limits for model-generated tool-call proposals.

These limits bound the work Sentinel performs on untrusted proposal arguments
*before* canonicalization, risk scoring, approval persistence, or execution. They
are deliberately conservative: legitimate filesystem reads/writes and shell
arguments used by the shipped tools are far smaller than these bounds.

The limits are shared by the API request schema, the ``ToolCallProposal`` model,
and ``SentinelGateway`` so that API proposals and direct ``ControlledAgent``
proposals are evaluated identically.
"""

from __future__ import annotations

import json
from typing import Any

# Maximum canonical (key-sorted, ASCII-escaped) JSON bytes for one proposal's
# arguments. This matches the historical API limit and comfortably covers the
# configured filesystem read/write bounds.
MAX_ARGUMENTS_SERIALIZED_BYTES = 65_536

# Maximum container nesting depth. Top-level arguments are depth 1. Legitimate
# tool arguments for the shipped tools are depth 2-3.
MAX_ARGUMENTS_NESTING_DEPTH = 8

# Maximum number of items in any single list/tuple/dict within the arguments.
MAX_ARGUMENTS_COLLECTION_ITEMS = 1_000

# Maximum length (characters) of any single string or object key. The serialized
# byte limit is the hard cap; this rejects a single oversized scalar earlier.
MAX_ARGUMENTS_STRING_LENGTH = 65_536


class ProposalLimitExceeded(ValueError):
    """Raised when proposal arguments exceed a deterministic resource limit."""


def _check_structure(value: Any, depth: int) -> None:
    if depth > MAX_ARGUMENTS_NESTING_DEPTH:
        raise ProposalLimitExceeded(
            f"arguments nesting depth exceeds {MAX_ARGUMENTS_NESTING_DEPTH}"
        )

    if isinstance(value, str):
        if len(value) > MAX_ARGUMENTS_STRING_LENGTH:
            raise ProposalLimitExceeded(
                f"argument string length exceeds {MAX_ARGUMENTS_STRING_LENGTH} characters"
            )
        return

    if isinstance(value, dict):
        if len(value) > MAX_ARGUMENTS_COLLECTION_ITEMS:
            raise ProposalLimitExceeded(
                f"argument object exceeds {MAX_ARGUMENTS_COLLECTION_ITEMS} keys"
            )
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProposalLimitExceeded("argument object keys must be strings")
            if len(key) > MAX_ARGUMENTS_STRING_LENGTH:
                raise ProposalLimitExceeded(
                    f"argument key length exceeds {MAX_ARGUMENTS_STRING_LENGTH} characters"
                )
            _check_structure(item, depth + 1)
        return

    if isinstance(value, (list, tuple)):
        if len(value) > MAX_ARGUMENTS_COLLECTION_ITEMS:
            raise ProposalLimitExceeded(
                f"argument array exceeds {MAX_ARGUMENTS_COLLECTION_ITEMS} items"
            )
        for item in value:
            _check_structure(item, depth + 1)
        return

    if value is None or isinstance(value, (bool, int, float)):
        return

    raise ProposalLimitExceeded(
        f"unsupported argument value type: {type(value).__name__}"
    )


def validate_proposal_arguments(arguments: Any) -> None:
    """Validate argument structure and size, raising ``ProposalLimitExceeded``.

    Structural checks (nesting depth, collection sizes, scalar lengths) run before
    JSON serialization so pathological nested input is rejected cheaply.
    """
    if not isinstance(arguments, dict):
        raise ProposalLimitExceeded("arguments must be a dictionary")

    _check_structure(arguments, depth=1)

    try:
        encoded = json.dumps(
            arguments,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise ProposalLimitExceeded(
            "arguments must contain only strict JSON-serializable values"
        ) from exc

    if len(encoded.encode("utf-8")) > MAX_ARGUMENTS_SERIALIZED_BYTES:
        raise ProposalLimitExceeded(
            f"serialized arguments exceed {MAX_ARGUMENTS_SERIALIZED_BYTES} bytes"
        )
