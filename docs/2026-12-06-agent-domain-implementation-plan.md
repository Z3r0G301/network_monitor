# Agent-Centered Domain Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the local server a persistent `local` agent with agent-scoped API and navigation for its IPAM, scopes, topology, events and configuration, while keeping Monitor as a global summary.

**Architecture:** Add a persistent local agent catalog in the administrative SQLite database and use the existing `ScopeSpec.collector_id` as its ownership key. Add HTTP contracts that validate agent/scope ownership; retain existing storage identities and use current event provenance. Replace the flat network selector as the primary navigation with an agent directory and agent detail pages. No remote enrollment is implemented.

**Tech Stack:** Python standard library HTTP server, SQLite, vanilla JavaScript/HTML/CSS, `unittest`, Node test runner.

**Spec:** `docs/2026-12-06-agent-centric-domain-design.md`

## Global Constraints

- Migrate the deployed scopes to agent `local` without changing scope IDs, CIDRs, `enabled`, profiles, host data or event history.
- Do not add/enable scopes, emit scans, or infer authorization from routes or observed neighbors.
- Persist the local agent idempotently in the admin database; preserve existing config revisions and admin users.
- Validate that every agent-scoped state, event and SSE request refers to a known agent and scopes owned by it.
- Keep IPAM and detailed host inventory scoped to one scope; same IPs in different scopes/agents remain distinct.
- Keep Monitor global and non-inventory; the detailed IPAM lives under an agent.
- Keep remote agents uncreatable/unmanageable until enrollment, transport and heartbeat are implemented.
- Preserve backend/frontend separation, existing HTTPS/CSRF protection, and live view focus/draft stability.

## Review Focus

- Admin DB version 1/2 upgrades to v3 with local agent insertion but unchanged applied/desired revisions and users: test both legacy versions and idempotent reopen.
- Unknown agent and known agent with foreign/unknown `scope_id`: API returns 404 and no host/event queries are made for the rejected request.
- Global Monitor overview uses agent/scope labels and leaves IPAM/host identities out of the global view: HTTP and frontend tests assert exact ownership.
- Old `/topology` and current scope URLs: keep a redirect/compatibility behavior while new agent-scoped URLs operate; test redirects and selected-scope persistence.
- Agent heartbeat becomes stale: show the agent stale without creating DOWN host transitions; reuse/add a behavior test at the API/UI boundary.

### Task 1: Persistent Agent catalog and local migration

**Files:** `backend/admin.py`, `tests/test_admin.py`.

**Interfaces:**
- `AdminStore.list_agents() -> list[dict]`: returns allowlisted agent fields ordered by id.
- `AdminStore.get_agent(agent_id: str) -> dict | None`: returns one allowlisted agent row.
- Schema v3 table `agents(agent_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, kind TEXT NOT NULL, created_at REAL NOT NULL, enabled INTEGER NOT NULL)`.
- Migration inserts only `{agent_id: "local", display_name: "Este servidor", kind: "local", enabled: true}` if absent.

- [x] Test migration of schema versions 1 and 2, preservation of revisions/users, default local record, and idempotent reopen.
- [x] Run the focused admin tests and confirm failure before implementation.
- [x] Implement migration and catalog methods without rewriting runtime config JSON.
- [x] Run focused admin tests and commit.

### Task 2: Agent-aware APIs, activity aggregation and SSE boundaries

**Files:** `backend/http.py`, `backend/store.py`, `tests/test_auth_http.py`, `tests/test_runtime.py`.

**Interfaces:**
- `HostStore.scoped_activity(agent_id: str | None = None, scope_id: str | None = None, limit: int = 100) -> list[dict]`: joins scoped events with their scope and current host description, adds `agent_id`, and returns newest first.
- `GET /api/agents`: catalog plus current per-agent health and scope counts.
- `GET /api/agents/{agent_id}`: known agent metadata, health, applied revision and that agent's scopes.
- `GET /api/agents/{agent_id}/state?scope_id=...`: selected scope state; reject scope not owned by the path agent.
- `GET /api/agents/{agent_id}/events?scope_id=...`: agent activity, optionally restricted to one owned scope.
- `GET /api/overview`: agent summaries and latest activity across all scopes, with agent/scope labels and no inventory payload.
- `/api/probes/stream?agent_id=...&scope_id=...`: validate both IDs and filter before forwarding events.

- [x] Add HTTP/store tests for known local agent, unknown agent, foreign scope, empty scopes, event attribution and global activity ordering.
- [x] Add SSE tests proving requests cannot receive another agent or scope's probe events.
- [x] Implement allowlisted responses; keep existing `/api/state` compatible during page migration.
- [x] Run focused API/runtime tests and commit.

### Task 3: Agent directory and detail shell

**Files:** `backend/http.py`, `static/agents.html`, `static/agents.js`, new `static/agent.html`, new `static/agent-shell.js`, `static/styles.css`, `tests/test_agents.js`, `tests/test_auth_http.py`.

**Interfaces:**
- `/agents` is the agent directory and renders only records returned by `/api/agents`.
- `/agents/{agent_id}` serves the agent detail shell after validating the id through the API.
- Agent detail subnavigation: `Resumen`, `Hosts/IPAM`, `Scopes`, `Topología`, `Eventos`, `Configuración`.
- Add a shared agent navigation renderer that reads the agent id and selected view from the URL and emits links preserving `agent_id` and `scope_id`.

- [x] Test directory cards use API agent records, local card links to `/agents/local`, and unknown detail IDs return 404.
- [x] Test nav links retain the selected agent and scope.
- [x] Replace the current flat `/agents` scopes editor page with the directory and detail shell; keep the scope form for Task 5.
- [x] Run focused HTTP/Node tests and commit.

### Task 4: Global Monitor and per-agent Hosts/IPAM

**Files:** `backend/http.py`, `static/index.html`, new `static/overview.js`, new `static/agent-hosts.html`, `static/app.js`, `static/styles.css`, `tests/test_agents.js`, `tests/test_auth_http.py`.

**Interfaces:**
- `/` renders global agent health and recent activity using only `/api/overview`; it does not render an IPAM or host inventory.
- `/agents/{agent_id}/hosts?scope_id=...` serves the IPAM/host page and fetches `/api/agents/{agent_id}/state?scope_id=...`.
- Host inventory selected-scope preference is stored under a per-agent key, `soc-monitor-scope:<agent_id>`.
- Existing card identity, search, event history, focus, selection and drafts continue to use the current stable host rendering behavior.

- [x] Add tests for overview with multiple scopes, agent/scope labels and no host inventory fields.
- [x] Add tests for hosts URL selecting only a scope owned by that agent and for distinct IPAM preferences per agent.
- [x] Convert `/` into the global overview and move the existing IPAM/host interface under the agent detail context.
- [x] Run focused page/API tests and commit.

### Task 5: Agent-owned Scopes, Topology, Events and Configuration views

**Files:** `backend/http.py`, `static/agents.html`, `static/agents.js`, new `static/agent-events.html`, new `static/agent-events.js`, new `static/agent-config.html`, `static/topology.html`, `static/topology-page.js`, `tests/test_agents.js`, `tests/test_topology.js`, `tests/test_auth_http.py`.

**Interfaces:**
- `/agents/{agent_id}/scopes` owns the existing create/edit/enable/disable form; every save remains an atomic revision and every new scope remains disabled until explicit enablement.
- `/agents/{agent_id}/topology?scope_id=...` fetches and streams only the selected agent/scope.
- `/agents/{agent_id}/events` shows newest activity across scopes owned by that agent and labels each scope.
- `/agents/{agent_id}/configuration` shows agent identity, health, capability/revision diagnostics; server-global TLS/auth/retention stay in `/settings` and scope probe profiles stay in Scopes.
- Legacy `/topology` redirects to `/agents/local/topology`; `/settings` remains global.

- [x] Add tests for config/list view ownership, topology state/SSE agent context, event attribution and compatibility redirect.
- [x] Move the existing scope form into the local agent's Scopes view without changing its API security and explicit activation semantics.
- [x] Add Events and Configuration views using allowlisted agent endpoints.
- [x] Update topology client to retain agent id and use scope preference scoped by agent.
- [x] Run focused tests and commit.

### Task 6: Documentation, full verification and independent review

**Files:** `README.md`, `docs/multiscope-operator-guide.md`, `docs/2026-12-06-agent-centric-domain-design.md`, `agents.md`, all changed tests.

- [x] Update navigation and API documentation; describe server-global vs agent vs scope ownership.
- [x] Confirm migration tests preserve current scope configuration and do not enable scopes.
- [x] Run `python3 -m unittest discover -s tests -v`.
- [x] Run `node --test tests/test_queries.js tests/test_agents.js tests/test_settings.js tests/test_auth_ui.js tests/test_topology.js`.
- [x] Run Python/JavaScript syntax checks and `git diff --check`; verify no new probes/config activation were executed.
- [x] Request a read-only independent audit, address required findings with tests, and commit the final result.
