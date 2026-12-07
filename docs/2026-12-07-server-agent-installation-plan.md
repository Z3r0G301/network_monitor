# Server and Remote Agent Installation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide a compatible server mode and a standalone agent mode that enrolls with a short-lived invitation, receives server-owned scopes, reports health/observations, and remains manageable from the server UI.

**Architecture:** The server remains the authority for agents and scopes. A one-time invitation binds enrollment to the server's current TLS leaf certificate; the agent stores its generated credential and endpoint privately. The agent polls its own configuration and uploads durable, sequence-numbered observations; server ingestion validates credential, agent, enabled scope and revision before deduplicating and recording.

**Tech Stack:** Existing Python standard library HTTP/TLS/SQLite, vanilla JS, Node tests and Python `unittest`; no runtime dependencies.

**Spec:** `docs/2026-12-07-server-agent-installation-design.md`

## Global Constraints

- Server mode remains the default and preserves current local `local` collector behavior.
- Agent mode starts no browser UI/listener and creates no implicit enabled scope.
- Enrollment invitations expire after 900 seconds, are single-use and carry at least 256 bits of randomness.
- Agent HTTPS enrollment verifies the pinned server certificate before sending credentials.
- Server stores only hashes of invitation and agent credentials; agent state is private (0600) and atomically written.
- Each scope owner is immutable. Removing one agent's last scope cannot modify another agent's scopes or history.
- Each executor receives only its own scopes. A 15-second authenticated lease is required before the agent can start each probe; local server dispatch remains restricted to `local`.
- Config revision is per agent; editing B cannot stale A's pending observations.
- Ingest accepts at most 100 observations and 256 KiB per request, validates exact agent/scope/revision ownership, and deduplicates `(agent_id, boot_id, sequence)`.
- Remote staleness is derived from actual heartbeats and never fabricates host DOWN events.
- Tests must not perform network discovery or invoke ping/arping/nmap; no service install, enablement, restart, merge or push.

## Review Focus

- Concurrent and replayed invitation requests: exactly one agent/credential identity is created; unrelated/reused tokens fail.
- Self-signed certificate, wrong pin, endpoint by IP, and certificate rotation: enrollment pins exactly the leaf supplied when invitation was created and fails closed on mismatch.
- Remote scope changes while jobs/in-flight probes exist: results from disabled, reassigned or stale revisions do not reach the central store.
- Retry after lost ingest response or agent process restart: outbox preserves order and central event/history insertion is idempotent.
- Agent disabled/revoked/stale: heartbeat cannot resurrect a revoked key or create host transitions; no remote scope is run by the server's local scheduler.
- The public agent transport listener exposes only the versioned machine API, not UI/inventory endpoints.
- Invalid or unknown applied runtime schema at startup: server fails closed before scheduling and never bootstraps an enabled scope.

### Task 1: Invitation and remote agent credential persistence

**Files:** `backend/admin.py`, new `backend/agent_protocol.py`, `tests/test_admin.py`, new `tests/test_agent_protocol.py`.

**Interfaces:** `AdminStore.create_invitation(actor, cert_fingerprint, now=None) -> dict`; `consume_invitation(token, idempotency_key, agent_secret_hash, display_name, now=None) -> dict | None`; `authenticate_agent(secret) -> dict | None`; `revoke_agent(agent_id, actor) -> bool`; protocol helpers validate/parse versioned tokens and hash credentials. Migrate schema v3 to v4 transactionally; preserve all existing records.

- [x] Write failing tests for token entropy/format, 900-second expiry, one-use and concurrent/replay behavior, remote credential hash-only storage, revoke and v3 migration preservation.
- [x] Run focused tests and observe failures.
- [x] Implement schema/API/helpers and private allowlisted agent health fields.
- [x] Run focused tests and commit (`c107b03`).

### Task 2: Per-agent configuration validation and control plane

**Files:** `backend/admin.py`, `backend/config.py`, `backend/runtime.py`, `backend/service.py`, `backend/scheduler.py`, `backend/app.py`, new `backend/agent_http.py`, `backend/http.py`, `tests/test_admin.py`, `tests/test_scopes.py`, `tests/test_runtime.py`, `tests/test_auth_http.py`, `tests/test_tls.py`.

**Interfaces:** Central admin revisions remain compatible; `agent_config_revisions` tracks each agent's desired/applied revision. `RuntimeConfig` allows zero or multiple agents and exposes `scopes_for(collector_id)`. `HostStore.apply_scopes(scopes, revision)` never transfers an existing scope owner and reconciles an empty list. `MonitorService(agent_id='local', lease=None)` dispatches only its collector. A dedicated TLS listener (8443 default) exposes only enrollment/control/heartbeat APIs. Control renews a 15-second monotonic lease.

- [x] Add tests for per-agent revisions, scoped runtime filtering, local scheduler exclusion of remote scopes, base-revision conflict, last-scope removal preserving other owners, immutable ownership and heartbeat freshness.
- [x] Add a dedicated listener test proving inventory paths are unavailable while agent v1 paths work.
- [x] Add startup tests proving unreadable/unknown applied config exits before bootstrap or scheduler construction.
- [x] Observe failures, then implement allowlisted machine endpoints and collector filtering.
- [x] Verify legacy local config/API behavior and commit (`2482276`).

### Task 3: Central idempotent observation ingestion

**Files:** `backend/store.py`, new `backend/agent_http.py`, `backend/agent_protocol.py`, new `tests/test_agent_ingest.py`, `tests/test_agent_http.py`.

**Interfaces:** `HostStore.ingest_agent_observations(agent_id, boot_id, observations, now=None) -> dict` records a bounded batch in one SQLite transaction with checks/events/host updates/receipts. A durable unique inbox key and payload digest distinguish duplicate, conflict and permanent rejection. Machine API derives agent from credential; validates owner, enabled scope, per-agent revision, CIDR/method/port/body size and ordered sequences. Invalid rows are permanently receipted so following rows advance; gaps do not advance.

- [x] Add failing tests for valid UP/DOWN observations, duplicate delivery, invalid ownership/revision, disabled scope, malformed records and request limits.
- [x] Simulate lost ACK after commit, identical retry (one event), conflicting retry, and a permanent rejection followed by the next sequence.
- [x] Implement transactional deduplication + central store updates; commit after focused tests (`50278c0`; telemetry completed in final implementation).

### Task 4: Standalone agent mode, pinned client and durable outbox

**Files:** `backend/app.py`, `backend/service.py`, `backend/store.py`, `backend/agent_http.py`, new `backend/agent_client.py`, new `backend/agent_runtime.py`, `monitor.py`, new `tests/test_agent_client.py`, `tests/test_agent_runtime.py`, `tests/test_app_modes.py`.

**Interfaces:** CLI `--mode server|agent`, `--enroll`, `--server`, `--state`; invitation uses a hidden prompt. `AgentState` is strict JSON written atomically mode 0600 and stores endpoint, pin, credential, agent ID and stream identity. `AgentClient` verifies SHA-256 leaf pin on the same TLS connection before secrets; persists enrollment idempotency key and credential before request; polls control/heartbeat each 5s; flushes <=100 ordered outbox rows; sends probe start/finish telemetry in low-latency batches. 15s monotonic lease gates each probe immediately before command launch; in-flight probes finish within method timeout. `MonitorService(agent_id=...)` dispatches only its collector.

- [x] Add failing tests for server default compatibility, agent no-listener/no-bootstrap behavior, prompt/input parsing, pin success/failure, state permissions/atomicity, retry after restart and ordered outbox delivery.
- [x] Test lease expiry while offline, start/finish telemetry ordering, outbox persistence across process restart, interrupted enrollment retry with same key/secret, and recovery from lost local state via revoke + new invite.
- [x] Implement agent client/runtime, durable bounded outbox and lease gating without changing host identity semantics.
- [x] Run focused tests and commit final implementation after independent review.

### Task 5: Agent administration UI and install experience

**Files:** `backend/http.py`, `static/agents.html`, `static/agents.js`, `static/agent.html`, `static/agent-shell.js`, `static/agent-scopes.js`, `static/agent-config.js`, `static/styles.css`, `tests/test_agents.js`, `tests/test_auth_http.py`.

**Interfaces:** authenticated `POST /api/agents/{agent_id}/invitations` creates a token, shown once alongside a copyable command and IP/port guidance. Agent list/detail uses heartbeat receipt and per-agent desired/applied revision. Rename/revoke are authenticated; scope path binds owner, submits `base_agent_revision` and only that agent's scopes. New scopes default disabled; edits changing CIDR/mode/interface/methods/ports disable them. Only explicit enable action activates. Stable DOM reconciliation remains required.

- [x] Add UI/API tests for invitation creation/one-time display, agent identity/status, rename/revoke and scope ownership across simultaneous agents.
- [x] Test removing A's last scope without affecting B, stale save conflict and rejection of owner changes in submitted JSON.
- [x] Implement UI and APIs; retain focus/drafts during polling; commit final implementation after independent review.

### Task 6: Installation templates, operator documentation and end-to-end audit

**Files:** `README.md`, `agents.md`, `soc-icmp-monitor.service`, new `soc-icmp-agent.service`, all relevant tests, `bitacora.md`.

- [x] Document both installation modes, invitation, endpoint/IP/port, pin behavior, private state, systemd, scope assignment/activation and revoke/re-enroll recovery.
- [x] Add end-to-end server/enrollment/control/config/ingest/revoke tests with loopback TLS and mocked probes only; assert no ping/arping/nmap is invoked.
- [x] Verify disconnected revoke expires lease, invalid config stops startup, stale agent causes no host DOWN, and duplicate ACK does not change host twice.
- [x] Run full Python and Node suites, syntax and diff checks; inspect git status for secrets/state.
- [x] Request read-only independent review, fix all Critical/Important findings with regression tests, rerun full suites and commit.
- [x] Confirm no service/repository deployment action or scope activation occurred.

## Review Corrections Applied

- A failed global runtime revision now revokes authorization to receive agent control config; the agent gets no new lease until a valid revision is applied.
- Reapplying an identical config after a failed global revision creates a fresh per-agent revision; normal identical pending/applied configs still avoid redundant revisions.
- Observation and telemetry ingestion require a per-agent revision confirmed by heartbeat and its parent global revision applied.
- Server-side scope read/merge/persist/apply operations are serialized across agent edits, local edits and revocation; local updates retain remote scopes.
- The systemd instructions and interactive enrollment use the same `/var/lib/network-monitor-agent/state.json` path.
- Credential replacement requires prior server-side revocation and an explicit `--reset-enrollment`; the old local state remains intact until new enrollment succeeds.
- The durable JSON outbox pauses probe dispatch at 9,000 queued observations and has hard limits of 10,000 observations and 16 MiB.
- Final verification: 192 Python tests and 81 Node tests pass; Python compilation, JavaScript syntax and `git diff --check` pass. Independent second review reports no blockers.
