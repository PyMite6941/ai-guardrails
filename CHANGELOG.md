# Changelog

## 1.0.2 (2026-12-07)

### Fixed
- **Outputs judged on stale input.** `validate_input` keeps the raw input per thread so the detectors see
  what was really sent, but it was never cleared. Every later `validate_output` on that thread re-scanned it,
  so on a pooled server thread one user's injection attempt blocked harmless replies to other users. An
  output is now judged on its own text; inputs still get the raw re-scan. Test: `tests/test_output_isolation.py`.
- **npm package could not import the Python engine.** `guardrail_auth.py`, `guardrail_users.py`,
  `guardrail_secret_stripper.py`, `guardrail_assistant.py`, `guardrail_models.py` and
  `guardrail_token_compressor.py` were imported by the entry points but missing from `files`, so 1.0.1
  failed with `No module named 'guardrail_auth'`. Use 1.0.2.

### Security (from the 2026-12-06 review)
- `emergency-override.sh`: re-enable credentials reach Python through the environment, never argv or source.
- Chat session ids must be plain ids before they become file paths.
- Outbound model requests re-check every redirect against the SSRF rules.
- The npm client verifies TLS certificates by default (`options.ca`; opt out with `rejectUnauthorized: false`).
- Blocked-output log previews go through the secret stripper; `guardrail_cli` writes `.env` with 0600.

### Added
- `guardrails/`: the rule-engine package (`GuardrailEngine` + rule functions) used by Clyde AI's
  `ai_guardrails_bridge`. Previously only in a local checkout; now in the repo (not in the npm package).

### Packaging
- The `publish` npm script is now `release`: npm runs a script named `publish` after every `npm publish`, so
  publishing started a second upload that failed with 409 ("Cannot publish over previously staged version").
  `repository.url` uses the `git+https://` form npm expects.
- Automatic releases: every push to `main` that changes a file shipped in the package publishes the next
  patch version (GitHub Actions, npm trusted publishing, provenance). Nothing changed, nothing published.

### Sync
- This repo and Clyde AI's first-party `clyde_guard/` hold the same code (file names and import lines differ).
  Clyde's `tools/sync_ai_guardrails_repo.py diff|export|import` maps between them.

## 1.0.1
- Agentic tool-call and MCP guardrails; `@ai-clyde` package name.
