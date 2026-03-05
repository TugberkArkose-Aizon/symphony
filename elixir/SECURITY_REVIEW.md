# Security Review Report

**Date:** 2026-03-05
**Scope:** Full codebase review of the Symphony Elixir orchestration application
**Reviewer:** Automated security analysis (AIZ-5)

---

## Executive Summary

This review identified **3 critical/high**, **8 medium**, and **9 low** severity findings across the web layer, core application, CI/CD pipeline, and dependency management. The most impactful issues are: unauthenticated HTTP endpoints, disabled WebSocket origin checking, unrestricted GraphQL proxy to Linear API, and shell command injection vectors via workflow configuration.

---

## Findings

### CRITICAL / HIGH

#### 1. No Authentication on HTTP Endpoints (HIGH)
**Files:** `lib/symphony_elixir_web/router.ex` (all scopes)

All routes are unauthenticated:
- Dashboard LiveView (`/`) exposes operational state, session IDs, token counts
- API endpoints (`/api/v1/state`, `/api/v1/refresh`, `/api/v1/:issue_identifier`) expose orchestrator data
- `POST /api/v1/refresh` triggers side effects with no access control

**Recommendation:** Add plug-based authentication (API key, basic auth, or bearer token). For internal-only use, ensure binding to `127.0.0.1`.

#### 2. WebSocket Origin Checking Disabled (HIGH)
**File:** `config/config.exs:15`
```elixir
check_origin: false
```

Any webpage on any domain can open a WebSocket to the LiveView endpoint — a cross-site WebSocket hijacking (CSWSH) vector. Combined with no auth, malicious pages can receive real-time orchestrator data.

**Recommendation:** Set `check_origin: true` or provide an explicit allowed-origin list.

#### 3. Unrestricted GraphQL Proxy to Linear (HIGH)
**File:** `lib/symphony_elixir/codex/dynamic_tool.ex:56-65`

The `linear_graphql` dynamic tool allows Codex agents to execute arbitrary GraphQL queries and mutations against Linear using Symphony's auth token. No query allowlisting, rate limiting, or mutation blocking exists. Codex processes untrusted issue content.

**Recommendation:** Add query allowlisting or mutation blocking. At minimum, restrict to read-only queries unless explicitly authorized.

#### 4. Shell Command Injection via Workflow Config (CRITICAL — requires config file control)
**Files:** `lib/symphony_elixir/workspace.ex:173`, `lib/symphony_elixir/codex/app_server.ex:175`

Workspace hooks execute via `System.cmd("sh", ["-lc", command])` where `command` is read from WORKFLOW.md. The codex command (`Config.codex_command()`) is passed to `bash -lc` via `Port.open`. Both accept arbitrary strings from the config file with no validation.

**Risk:** A compromised WORKFLOW.md enables arbitrary command execution.

**Recommendation:** Validate or allowlist the codex command. Consider using `System.cmd` with explicit argv instead of shell interpretation.

### MEDIUM

#### 5. Hardcoded `secret_key_base` in Config
**File:** `config/config.exs:14`
```elixir
secret_key_base: String.duplicate("s", 64)
```
While overridden at runtime by `HttpServer` (which generates a random key), if the endpoint starts without going through `HttpServer.start_link/1`, this trivially guessable secret protects sessions/CSRF.

**Recommendation:** Replace with a placeholder that crashes on use (e.g., `raise`), ensuring only the runtime-generated key works.

#### 6. Predictable Signing Salts
**Files:** `config/config.exs:13`, `lib/symphony_elixir_web/endpoint.ex:11`
```elixir
live_view: [signing_salt: "symphony-live-view"]
signing_salt: "symphony-session"
```
Static human-readable salts reduce derived key entropy. Phoenix generators produce random salts by default.

**Recommendation:** Replace with randomly generated salts.

#### 7. API Routes Lack CSRF Protection
**File:** `lib/symphony_elixir_web/router.ex:30-40`

API scope (including `POST /api/v1/refresh`) has no CSRF mitigation and no API authentication. Combined with `check_origin: false`, cross-origin POST attacks are possible.

#### 8. Information Disclosure via API
**File:** `lib/symphony_elixir_web/presenter.ex:63-83`

Endpoints expose filesystem paths (`Path.join(Config.workspace_root(), issue_identifier)`), session IDs, and internal orchestrator state.

#### 9. Unsanitized `issue_identifier` in `Path.join`
**File:** `lib/symphony_elixir_web/presenter.ex:69`

The URL parameter `issue_identifier` is passed directly to `Path.join/2` without format validation.

**Recommendation:** Validate against expected pattern (e.g., `/^[a-zA-Z0-9._-]+$/`).

#### 10. Missing `permissions` in GitHub Actions Workflows (HIGH for CI/CD)
**Files:** `.github/workflows/make-all.yml`, `.github/workflows/pr-description-lint.yml`

Neither workflow declares `permissions:`. GitHub defaults to read-write tokens on many configurations. Only `contents: read` is needed.

**Recommendation:** Add `permissions: { contents: read }` to both workflows.

#### 11. Unpinned GitHub Actions (Supply Chain)
**Files:** Both workflow files

`actions/checkout@v4`, `jdx/mise-action@v3`, `actions/cache@v4` use mutable tags. A compromised upstream repo could inject malicious code.

**Recommendation:** Pin all actions to full commit SHAs.

#### 12. No Dependency Audit in CI
The CI pipeline has no `mix hex.audit` step. Known CVEs in transitive dependencies go undetected. No Dependabot or Renovate configuration exists.

### LOW

#### 13. Unnecessary Multipart Parser
**File:** `lib/symphony_elixir_web/endpoint.ex:23` — `:multipart` parser enabled but no upload endpoints exist.

#### 14. Session Cookie Missing `same_site`
**File:** `lib/symphony_elixir_web/endpoint.ex:8-12` — No `same_site: "Strict"` on session options.

#### 15. Inline JavaScript Prevents Strict CSP
**File:** `lib/symphony_elixir_web/live/dashboard_live.ex:172` — `onclick` handler prevents strict CSP deployment.

#### 16. No Rate Limiting on Endpoints
No rate limiting on any endpoint. `POST /api/v1/refresh` could cause DoS on the orchestrator.

#### 17. Static Assets Bypass Security Headers
**File:** `lib/symphony_elixir_web/router.ex:17-22` — Static asset scope skips `put_secure_browser_headers`.

#### 18. Aggressive Caching Without Cache-busting
**File:** `lib/symphony_elixir_web/controllers/static_asset_controller.ex:28` — 1-year cache with no content hash in URLs.

#### 19. Log Injection via Issue Data
Multiple files log issue identifiers/titles without sanitizing control characters or newlines.

#### 20. CI Cache Poisoning Risk
`actions/cache` with `restore-keys` fallback allows PR cache poisoning that persists across runs.

#### 21. Template Injection Surface
**File:** `lib/symphony_elixir/prompt_builder.ex:18-25` — Issue data rendered via Solid/Liquid templates. `strict_variables` and `strict_filters` are enabled (good), but complex template logic in issue content could cause resource exhaustion.

---

## Positive Security Patterns

- **Runtime secret generation:** `HttpServer` generates cryptographically strong `secret_key_base` at startup
- **Workspace path validation:** Good traversal protection with symlink detection (`workspace.ex:213-256`)
- **Configuration schema validation:** NimbleOptions enforces config structure
- **CSRF on browser routes:** `:protect_from_forgery` plug in browser pipeline
- **HEEx auto-escaping:** LiveView templates auto-escape interpolated values
- **Build-time static assets:** `StaticAssets` compiles files into module attributes, preventing runtime path traversal
- **Environment variable secrets:** `$ENV_VAR` syntax supported for API tokens
- **`.gitignore` coverage:** `.env`, `.secrets`, `.credentials` excluded
- **Hook timeouts:** Shell hooks have configurable timeouts with brutal kill
- **Lockfile integrity:** All Hex dependencies include SHA256 hashes

---

## Top Priority Remediations

1. Add authentication to HTTP endpoints (or ensure localhost-only binding)
2. Enable WebSocket origin checking (`check_origin: true`)
3. Add query allowlisting to the `linear_graphql` dynamic tool
4. Add `permissions: { contents: read }` to CI workflows
5. Pin GitHub Actions to commit SHAs
6. Add `mix hex.audit` to CI pipeline
7. Replace hardcoded signing salts with random values
8. Validate `issue_identifier` parameter format
