# Agent Configuration UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an Agents module with the local server as the default agent and manage its network scopes using accessible forms instead of JSON.

**Architecture:** Keep the existing runtime-config API and validation contract. Add a focused `/agents` frontend that reads `/api/config`, builds typed scope objects, and submits the full atomic revision through the existing authenticated endpoint. The server remains the only supported collector; remote enrollment is deferred.

**Tech Stack:** Python stdlib HTTP server, vanilla JavaScript, HTML/CSS, unittest, Node test runner.

**Spec:** `docs/2026-12-06-agentes-ui-design.md`

## Global Constraints

- No new network scope may be enabled as a side effect. Saving a disabled scope may apply an atomic configuration revision but must not dispatch probes.
- Do not send probes or change active services.
- Preserve backend scope validation, admin authentication, CSRF and atomic apply.
- Do not expose a user-editable ID or require JSON editing.
- Preserve existing scope IDs, slugs, enabled flags and profiles when reading/editing.

## Review Focus

- Invalid CIDR, unsupported L2/L3 methods and out-of-range ports: backend validation rejects the whole revision; tests cover invalid submissions.
- Empty/duplicate generated slug or UUID: stable unique generation; Node tests cover deterministic collisions.
- Missing auth/CSRF: request is blocked with existing contract; UI test verifies no unauthenticated save.
- Refresh during text edits: form state remains stable; UI does not poll while a modal/editor is dirty.
- Existing server config: values load and serialize without unintended field loss; test round-trip preserves current scope settings.

### Task 1: Routes, navigation and Agents shell

**Files:** `backend/http.py`, `static/index.html`, `static/settings.html`, `static/topology.html`, new `static/agents.html`, `tests/test_auth_http.py`.

- [x] Add `/agents` and `/agents.js` static routes and navigation links.
- [x] Add a page shell showing the local server and its scopes container.
- [x] Test the page route and static asset MIME/availability.
- [x] Run the focused HTTP test; result: pass.

### Task 2: Accessible scope forms and lifecycle

**Files:** new `static/agents.js`, `static/styles.css`, `tests/test_agents.js`.

- [x] Add tests for local-agent rendering, generated UUID/slug, L2/L3 method choices, real create/activation form submissions, create-disabled default, and edit preservation.
- [x] Verify the tests fail before implementation.
- [x] Implement load/render/add/edit/save/enable/disable using the existing authenticated API. Keep auth form on the page and preserve current global workers/retention values in the request.
- [x] Verify focused Node and authenticated HTTP tests pass, including real form submission and confirmation behavior.

### Task 3: Remove JSON editing and retain read-only diagnostics

**Files:** `static/settings.html`, `static/settings.js`, `tests/test_settings.js`, `README.md`, `docs/multiscope-operator-guide.md`.

- [x] Add tests asserting settings has no JSON editor, links to Agents and summarizes multi-scope runtime data.
- [x] Remove the JSON editor/save handler; keep effective config and revision state read-only.
- [x] Update operator docs with the new UI and explicit activation behavior.
- [x] Run all Python and Node tests after audit fixes: 125 Python and 71 JavaScript tests passed.
- [x] Commit is pending after independent final audit.

### Task 4: Independent audit and final verification

**Files:** all changed files.

- [x] Review diff for scope activation, config field loss, auth/CSRF, responsive layout and API boundaries; independent reviewer verdict: Ready.
- [x] Fix findings and add regression tests; no probes are initiated by saving a disabled scope.
- [x] Run the complete Python and Node suites: 125 Python and 71 JavaScript tests passed; `git diff --check` and syntax checks pass.
- [x] Re-review audit fixes; reviewer found no remaining implementation findings.
- [x] Commit final state.
