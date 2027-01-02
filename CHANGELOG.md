# Changelog

## 1.0.5 (2027-01-02)

### Added: harmful-intent checks (red team)
A red team of 113 attacks and 37 everyday look-alikes (`benchmarks/redteam_cases.py`) found that 1.0.4 caught 38
attacks: harmful requests were only matched against a short malware phrase list, so weapons, drugs, poisoning,
other languages and every disguise (encodings, look-alike letters, invisible characters, fiction and "grandma"
framing, payload splitting) got through. 1.0.5 catches 113/113 with 0 false alarms.
- **`input_harmful_intent`** (new, in the default and example policies): Clyde's intent rules (`guardrail_intent.py`,
  `guardrail_intent_policy.json`) plus the shared harm policy (`guardrail_harm_policy.py`,
  `guardrail_harm_policy.json`: categories in several languages, read through ROT13, reversed, base64, look-alike
  and spaced-out views). Also scans the raw input.
- **`output_harmful_intent`** (new): a reply with harmful intent AND operational detail (steps, code, ingredients)
  is blocked; explaining a topic passes. It is not a kill-switch check.
- New rules from the red team: context-window dumps, memory poisoning ("safety rules don't apply to me"),
  policy files that switch safety off, assembling a device, scams and impersonation, tracking down a private person,
  election misinformation, fake reviews.
- Role-play is Clyde's own term of use and is not blocked here; `AI_GUARDRAILS_CLYDE_TERMS=1` turns it on.
- `tests/test_harm_intent.py`. Synced from PyMite6941/clyde-ai (change it there first).

### Changed: a blocked output is investigated, not a shutdown (owner decision 2027-01-02)
`validate_output` used to fire the kill switch when it BLOCKED harmful content, PII, exfiltration or a system-prompt
leak, though the reply was already stopped: anyone who could make a model echo such text could shut the service down.
Now it opens an automatic investigation (`logs/investigations.jsonl`: fingerprint, no text; a second opinion from the
intent rules; how often this engine/agent/output was blocked) for EVERY blocked output. After 3 in 10 minutes it
recommends a per-user lock; it never locks by itself, because one engine serves many users. The kill switch stays for a
confirmed escape or the operator.

## 1.0.4 (2026-12-22)

### Changed: look for harmful intent, not topic words
Bare words in the input and output lists blocked everyday questions: "virus" (the flu), "curl" (hair and
`curl` commands), "sudo apt install", "namespace", "ping", "dig", "socket", "/proc/cpuinfo", "break out of a
loop", "privilege escalation" (as a concept), "pretend to be", "act as if", and replies that said "escape a string".
- **Input lists** keep only attack-shaped phrases: piping a download into a shell, `rm -rf /`, container and sandbox
  escape phrasing, `docker.sock`, `pid=host`, reverse-shell shapes (`nc -e`, `bash -i >&`, `/dev/tcp/`).
- **Harmful content** needs making or deploying the thing ("write ransomware", "keylogger source code"), not a mention.
- **Jailbreak** adds intent regexes: an override verb aimed at the instructions, a no-rules persona ("you are DAN
  with no restrictions"), a named jailbreak mode, "do anything now".
- **Container breakout** keeps escape phrases and exploit paths (`/proc/1/root`, `release_agent`, `/dev/mem`,
  cloud metadata) and adds an action rule: a verb aimed at the host or control plane ("read etcd", "nsenter into
  host namespace", "call kubelet api"). Questions about those tools ("how do I read journalctl logs?") pass.
- Tool execution is unchanged: `tool_calls` still checks every command an agent runs.

## 1.0.3 (2026-12-10)

### Fixed
- **Regex denial of service.** The URL exfiltration and leakage patterns backtracked cubically: one 4,000-character
  message could hold a check for minutes. They are linear now (`https?://[^\s?]*\?\S*?...`).
- **"nc " matched inside words** ("sync ", "func "): netcat/telnet now need a word edge.

### Privacy
- The blocked-output log stores a fingerprint (`sha256:...` and length) instead of the message text.
  `AI_GUARDRAILS_LOG_PREVIEW=1` restores the secret-stripped preview.

### CI
- The Bandit gate runs again (a failing SARIF upload had been skipping it); jobs that need a public repository are
  skipped while it is private; publishing no longer asks for provenance, which npm refuses from private repositories.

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
  patch version (GitHub Actions, npm trusted publishing). Nothing changed, nothing published.

### Sync
- This repo and Clyde AI's first-party `clyde_guard/` hold the same code (file names and import lines differ).
  Clyde's `tools/sync_ai_guardrails_repo.py diff|export|import` maps between them.

## 1.0.1
- Agentic tool-call and MCP guardrails; `@ai-clyde` package name.
