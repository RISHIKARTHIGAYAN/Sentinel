# Sentinel V4 — Execution Trust Boundary

This document defines what Sentinel V4 actually enforces and what it does **not**
enforce. It must be read before describing Sentinel V4 as a sandbox or isolation
boundary.

## What Sentinel V4 mediates

Sentinel V4 mediates **structured, model-generated tool proposals**:

1. A model/agent emits a `ToolCallProposal` (tool name plus JSON arguments).
2. `ControlledAgent` forwards the proposal to `SentinelGateway`.
3. The gateway validates argument resource limits, risk-scores the proposal,
   applies deterministic policy, enforces session expiry and allowlists, and
   either blocks, requests human approval, or invokes a registered executor.
4. Decisions and outcomes are written to the append-only, hash-chained audit
   log.

The gateway is the mandatory path for the shipped tools (`fs_read`, `fs_write`,
`shell_exec`) used by the scripted integration and the HTTP API.

## What is NOT a security boundary

- **Python private attributes are not a security boundary.** Prefixing names
  with `_` (for example `ControlledAgent._gateway` or
  `SentinelGateway._executors`) only signals intent. It does not prevent access.
- **Arbitrary untrusted Python executing inside the Sentinel process can access
  internal objects and OS capabilities** — including executors, the approval
  manager, the SQLite database, credentials loaded by the process, and the
  operating system. No in-process Python construct (private attributes, `__slots__`,
  proxies, or metaclasses) provides isolation from co-resident code.
- **Arbitrary model-generated code must not be executed in-process.** Sentinel
  evaluates structured proposals; it does not run model-written Python.
- **Process/container isolation is required before supporting arbitrary
  untrusted code.** That isolation is not implemented by this phase.

## Current integration status

- The current implementation is a **scripted agent integration**, not an
  autonomous LLM agent. Decisions are produced by deterministic, local logic.
- The HTTP API and the demo use `RestrictedHostProcessRunner`, which supports
  only `SandboxProfile.SUBPROCESS_RESTRICTED` (harmless diagnostic `--version`
  commands). They do **not** configure `DockerSandboxRunner`.
- A `DockerSandboxRunner` implementation exists in the codebase (using the
  `python:3.12-slim` base image), but it is **not wired into the current HTTP API
  or demo workflow**.
- Operations that require `SandboxProfile.DOCKER` (for example non-diagnostic
  `shell_exec` such as `git status`) are **unavailable through the configured
  API/demo runner and fail closed**. There is an explicit refusal to fall back
  to host execution; the required sandbox runner is not silently substituted.

## Session and proposal limits (enforced in this phase)

- Database-backed sessions must carry a finite, timezone-aware `expires_at`.
  Missing or malformed expiry is rejected. The gateway re-checks expiry
  independently of the route-level check.
- Persisted session allowlists are parsed fail-closed. Malformed JSON, non-list
  values, invalid/unknown tool names, and empty-string entries make the session
  inactive rather than unrestricted. A valid, intentionally configured empty
  list means "no tool restriction" (role and policy checks still apply).
- Proposal arguments are bounded deterministically before canonicalization,
  risk evaluation, approval persistence, or execution: serialized byte size,
  nesting depth, collection size, and scalar length.

## What this means for callers

`ControlledAgent` exposes no public executor/approval/database handle and every
proposal is gateway-mediated. That statement describes the **public API surface**
only. It is not a claim that in-process code cannot reach the same capabilities.
Use OS-level process/container isolation (with the necessary seccomp/AppArmor/
Windows Job Object style controls) if untrusted code becomes part of the threat
model.
