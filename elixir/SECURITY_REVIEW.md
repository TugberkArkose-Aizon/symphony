# Security Review — Symphony Elixir Reference Implementation

**Date:** 2026-03-05
**Scope:** Full codebase review of `elixir/` directory
**Commit:** b0e0ff0

## Executive Summary

Symphony is designed as a "low-key engineering preview for testing in trusted
environments." The security posture reflects this: the HTTP server defaults to
localhost binding, workspaces have symlink-escape protection, and issue
identifiers are sanitized before use in filesystem paths. However, several
findings warrant attention before any broader deployment.

## Findings

### HIGH — H1: WebSocket origin checking disabled

**File:** `config/config.exs:15`
**Code:** `check_origin: false`

Phoenix's `check_origin` is set to `false`, meaning WebSocket connections
(used by LiveView) accept requests from any origin. If the dashboard is
network-reachable (e.g. port-forwarded or bound to `0.0.0.0`), a malicious
page could open a cross-site WebSocket connection and interact with the
dashboard LiveView session.

**Recommendation:** Set `check_origin: :conn` or an explicit origin list.
Since the server host/port is dynamic (determined at runtime in
`http_server.ex`), `:conn` is the pragmatic default.

---

### HIGH — H2: Static LiveView signing salt

**File:** `config/config.exs:13`
**Code:** `live_view: [signing_salt: "symphony-live-view"]`

**File:** `lib/symphony_elixir_web/endpoint.ex:11`
**Code:** `signing_salt: "symphony-session"`

The signing salts are static, publicly known strings committed to the
repository. While the `secret_key_base` is regenerated at runtime (see
`http_server.ex:86`), the static compile-time value
(`String.duplicate("s", 64)` in `config.exs:14`) is used during tests and
any scenario where `HttpServer.start_link` is not called. If the
compile-time secret is ever used in production, the static salts make token
forgery trivial.

**Recommendation:** Generate random salts at runtime alongside the
`secret_key_base`, or document that the compile-time config is strictly
non-production.

---

### HIGH — H3: No authentication on HTTP endpoints

**File:** `lib/symphony_elixir_web/router.ex`

The dashboard and API endpoints (`/`, `/api/v1/state`,
`/api/v1/:issue_identifier`, `/api/v1/refresh`) have no authentication.
Anyone who can reach the server port can:
- View all running issues, identifiers, session IDs, token counts
- Trigger an orchestrator refresh via `POST /api/v1/refresh`
- View workspace paths and retry error details

**Mitigating factor:** The server defaults to `127.0.0.1` binding
(`config.ex:46`), limiting exposure to localhost.

**Recommendation:** Add a simple bearer-token or shared-secret auth plug
for non-localhost deployments. At minimum, document the localhost assumption
prominently.

---

### MEDIUM — M1: Workspace hook commands executed via shell

**File:** `lib/symphony_elixir/workspace.ex:173`
**Code:** `System.cmd("sh", ["-lc", command], cd: workspace, ...)`

Hook commands (`after_create`, `before_run`, `after_run`, `before_remove`)
from `WORKFLOW.md` are executed in a shell with login profile sourcing
(`-lc`). While these commands are operator-configured (in-repo), the shell
execution model means any value in `WORKFLOW.md` becomes arbitrary code
execution on the host.

**Mitigating factor:** `WORKFLOW.md` is version-controlled and
operator-owned.

**Recommendation:** Document this trust boundary explicitly. Consider
validating hook commands against an allowlist pattern or at least logging a
startup warning when hooks are configured.

---

### MEDIUM — M2: Codex command from WORKFLOW.md executed via Port.open

**File:** `lib/symphony_elixir/codex/app_server.ex:168-179`
**Code:** `Port.open({:spawn_executable, ...}, args: ["-lc", Config.codex_command()])`

The `codex.command` configuration value from `WORKFLOW.md` is passed to
`bash -lc` via an Erlang port. Like hook commands, this is operator-
controlled but represents a direct code execution vector.

**Mitigating factor:** Same as M1 — operator-controlled config.

**Recommendation:** Same as M1.

---

### MEDIUM — M3: Unrestricted GraphQL passthrough to Linear API

**File:** `lib/symphony_elixir/codex/dynamic_tool.ex:56-65`

The `linear_graphql` dynamic tool allows the agent to execute arbitrary
GraphQL queries and mutations against the Linear API using the configured
`LINEAR_API_KEY`. There is no query validation, mutation restriction, or
scope limiting. An agent session could:
- Read issues from other projects
- Modify or delete issues
- Change team settings

**Mitigating factor:** This is intentional for agent autonomy. The Linear
API key's own scopes provide the authorization boundary.

**Recommendation:** Document this clearly. Consider offering a read-only
mode or mutation allowlist for stricter deployments.

---

### MEDIUM — M4: Auto-approval of all agent actions

**File:** `lib/symphony_elixir/codex/app_server.ex:467-540`

When the approval policy resolves to `"never"` (mapped to
`auto_approve_requests: true` at line 52), all command execution requests,
file change requests, and patch approvals are automatically approved without
inspection. The default approval policy in `config.ex:35-41` rejects
sandbox approvals, rules, and MCP elicitations, but if overridden to
`"never"` in `WORKFLOW.md`, all gates are removed.

**Mitigating factor:** The `"never"` policy must be explicitly configured.
The default policy is restrictive.

**Recommendation:** Log a prominent warning when running with `"never"`
approval policy.

---

### LOW — L1: No rate limiting on API endpoints

**File:** `lib/symphony_elixir_web/router.ex`

The HTTP API has no rate limiting. While localhost-bound by default, the
`POST /api/v1/refresh` endpoint triggers an orchestrator poll cycle and
could be abused to create excessive Linear API calls.

**Recommendation:** Add a simple rate limit on the `/api/v1/refresh`
endpoint (e.g. 1 request per 10 seconds).

---

### LOW — L2: No HTTPS / TLS support

**File:** `lib/symphony_elixir/http_server.ex`

The server runs plain HTTP only. Session cookies and LiveView tokens are
transmitted in cleartext.

**Mitigating factor:** Localhost binding makes network sniffing unlikely.

**Recommendation:** Document the localhost assumption. For network
deployments, add TLS configuration support or recommend a reverse proxy.

---

### LOW — L3: Issue data rendered in dashboard without additional sanitization

**File:** `lib/symphony_elixir_web/live/dashboard_live.ex:155-187`

Issue identifiers, states, session IDs, and error messages from Linear are
rendered in the LiveView template. Phoenix's HEEx templates auto-escape
`<%= %>` expressions by default, which prevents XSS. However, the
`data-copy` attribute (line 172) and `title` attribute (line 186) contain
user-controlled data. These are properly escaped by HEEx attribute handling.

**Status:** No vulnerability — Phoenix auto-escaping handles this correctly.
Noted for awareness.

---

### LOW — L4: Potential log injection

**Files:** `lib/symphony_elixir/workspace.ex:169,196`,
`lib/symphony_elixir/codex/app_server.ex:91,106,117`

Issue identifiers, workspace paths, and error reasons are interpolated
directly into Logger calls. While the `safe_identifier/1` function
(`workspace.ex:116`) sanitizes identifiers for filesystem use
(`[^a-zA-Z0-9._-]` → `_`), the raw `issue_identifier` and `issue_id`
values from Linear are used in log messages. A crafted issue identifier
could inject misleading log entries.

**Mitigating factor:** Elixir's Logger does not interpret control
characters, so this is primarily a log readability concern rather than a
code execution risk.

**Recommendation:** Consider sanitizing log interpolations from external
sources, or use structured logging with separate fields.

---

### INFO — I1: deps/ directory committed to repository

The `elixir/deps/` directory is committed to the repository (at least
`decimal` and `yamerl` are present). This is unusual for Elixir projects
and increases supply chain risk — a compromised commit could modify
dependency source code directly.

**Recommendation:** Add `deps/` to `.gitignore` and rely on `mix deps.get`
with `mix.lock` for reproducible builds.

---

## Positive Security Observations

1. **Runtime secret generation** (`http_server.ex:85-87`): The
   `secret_key_base` is generated from 48 bytes of
   `:crypto.strong_rand_bytes` at server startup, overriding the static
   compile-time value.

2. **Workspace symlink protection** (`workspace.ex:230-255`):
   `ensure_no_symlink_components/2` walks each path component using
   `File.lstat` to detect symlink escape attempts before workspace
   operations.

3. **Workspace path validation** (`workspace.ex:213-227` and
   `app_server.ex:144-159`): Both the workspace manager and app server
   validate that workspace paths are within the configured root and are not
   the root itself.

4. **Identifier sanitization** (`workspace.ex:115-117`):
   `safe_identifier/1` strips non-alphanumeric characters from issue
   identifiers before using them in filesystem paths, preventing path
   traversal.

5. **CSRF protection on browser pipeline** (`router.ex:13`):
   `protect_from_forgery` is included in the browser pipeline.

6. **Default localhost binding** (`config.ex:46`): The HTTP server defaults
   to `127.0.0.1`, limiting network exposure.

7. **Gitignore covers secrets** (`.gitignore:42-47`): `.env`, `.env.*`,
   `.secrets`, and `.credentials` are properly gitignored.

8. **Sandbox policy defaults** (`config.ex:759-774`): The default
   `turn_sandbox_policy` restricts writable roots to the workspace
   directory and disables network access.

9. **Static asset serving uses allowlist** (`static_asset_controller.ex`):
   Static assets are served from a fixed set of routes mapped to
   `StaticAssets.fetch/1`, not from arbitrary filesystem paths.
