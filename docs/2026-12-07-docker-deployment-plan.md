# Docker Compose Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (- [ ]) syntax for tracking.

**Goal:** Add a reproducible Linux Docker Compose deployment for the existing server and agent modes, persistent runtime state, L2-capable host networking, and a bind-mounted development workflow.

**Architecture:** One non-root image runs either current CLI mode. Compose starts server by default and puts persistent remote agent behind a profile; both use host networking and only CAP_NET_RAW, with named volumes for SQLite/agent state and read-only mounted TLS files. A development override bind-mounts source without changing production image behavior.

**Tech Stack:** Dockerfile, Docker Compose v2, Python 3.12 slim on Debian Bookworm, system iproute2/iputils-ping/iputils-arping, Python unittest and PyYAML available only to the test harness.

**Spec:** docs/2026-12-07-docker-deployment-design.md

## Global Constraints

- docker compose up starts only the server service; remote agent is profile-gated.
- L2-capable services require Linux Docker Engine, network_mode host, and only CAP_NET_RAW.
- Never use privileged, NET_ADMIN, port mappings together with host networking, or copy runtime secrets/databases into the image.
- Preserve server DBs, agent credential/outbox state and TLS files across image replacement; named volumes and bind-mounted TLS remain outside the image.
- Fresh server bootstrap uses --bootstrap-disabled; Compose must not enable or create an authorized network scope.
- Compose binds and ports are configurable separately for web and agent listeners; both bind to loopback by default, with remote exposure documented as an explicit firewall-protected change.
- Validation may parse manifests and run tests but must not start scanning services, modify installed units, or activate scopes.

## Review Focus

- User changes bind/ports to a local IP: .env substitution and SOC_PUBLIC_ORIGIN must remain valid and compose config must accept the manifest.
- Empty/missing TLS files: server must fail with actionable setup instructions and never create fake paths that look like a certificate.
- docker compose up with the agent profile absent must not start an unenrolled agent.
- Image updates must preserve server DBs, credentials, outbox and certificates.
- An agent using host networking and a specific interface must have the OS utilities and CAP_NET_RAW, without NET_ADMIN or privileged.

### Task 1: Build image and Compose runtime modes

**Files:** new Dockerfile, .dockerignore, compose.yaml, .env.example; modify .gitignore; new tests/test_container_packaging.py.

**Interfaces:** Both services use image tag soc-discovery:local, built from the repository root. server is the default service. agent uses profile agent, named state volume at /var/lib/network-monitor-agent, and CLI --mode agent. UID/GID build args APP_UID/APP_GID come from SOC_UID/SOC_GID. Listener config uses SOC_BIND, SOC_WEB_PORT, SOC_AGENT_BIND, SOC_AGENT_PORT, and SOC_PUBLIC_ORIGIN (defaulting to local HTTPS origin).

- [x] Write PyYAML unittest assertions for image runtime dependencies, non-root UID, default server mode, disabled bootstrap, host networking, minimal capability set, no port mappings, persistent DB/state volumes, TLS mounted read-only, and agent profile gating.
- [x] Run python3 -m unittest tests.test_container_packaging -v; verified the expected initial failure before adding the deployment artifacts.
- [x] Implement the image and Compose definitions; exclude repository state and secrets in .dockerignore, and whitelist .env.example in Git.
- [x] Re-run focused tests; Docker Compose CLI validation is unavailable because Docker CLI is not installed.
- [x] Run full Python and Node suites; commit is performed after final review.

### Task 2: Development override and operator guide

**Files:** new compose.dev.yaml; modify README.md, agents.md, docs/2026-12-07-docker-deployment-plan.md; tests in tests/test_container_packaging.py.

**Interfaces:** Dev command is docker compose --env-file .env -f compose.yaml -f compose.dev.yaml up --build. Persistent server and agent volumes remain the same as production; source is mounted read-only at /opt/network-monitor. Agent enrollment is an interactive one-off docker compose run --rm -it agent ... --enroll; steady-state agent is started only after its state volume contains the enrolled state.

- [x] Add tests for dev source mount and documentation of first-run TLS, origin/binds, L2 requirements, agent enrollment/steady state, volume-preserving updates, and firewall guidance.
- [x] Run focused documentation/manifest tests and observe failures.
- [x] Add the dev override and concise setup, update, backup, rollback, and agent enrollment instructions.
- [x] Validate YAML with PyYAML; Compose config and image build are unavailable because Docker CLI is not installed in this environment.
- [x] Run full Python and Node suites, py_compile, node --check, and git diff --check; inspect final tree for secrets. Commit follows final review.
- [x] Request a read-only independent implementation review, address both findings with regression coverage, and receive follow-up confirmation that they are resolved.

## Execution

Implementation proceeded in the isolated worktree. Docker Engine and Compose were installed on the Ubuntu host for live validation; service cutover preserved the existing scopes and databases. A single gateway ARP test and the existing authorized scopes verified runtime L2 behavior.

## Verification record

- `python3 -m unittest tests.test_container_packaging -v`: 12 tests pass, including actual `docker compose config` validation.
- Full Python suite: 207 tests pass. Node suite: 81 tests pass. `py_compile`, targeted `node --check`, and `git diff --check` pass.
- Docker image built successfully; container starts healthy, serves HTTP 200 on the panel listener and TLS on the agent listener. Existing admin revision 4, two enabled scopes, host inventory, and history were migrated from a verified backup.
- Independent review found broad default listener binds and an optional empty agent URL. Both were corrected: listeners default to loopback, Compose requires `SOC_SERVER_URL`, and the server origin has a safe loopback fallback so an agent-only host does not need server web settings. Follow-up review confirmed the corrections.
- Live validation exposed two L2 issues that static review did not: Docker's `no-new-privileges` blocked file capabilities, and `arping` rejected float deadlines such as `1.0`. The image now grants file `CAP_NET_RAW` only to `ping`/`arping` while keeping the app non-root, and formats ARP deadlines as integers. Regression tests cover both.
- A container `arping` request and the application helper received the gateway's MAC; the monitor database recorded the gateway ARP check as UP, alongside ICMP UP. The old systemd monitor is disabled to prevent duplicate scans. A pre-cutover database backup is retained under `/var/backups/soc-discovery/`.
