# Security and Evaluation

This document describes SkillShield's threat model, the specific protections implemented in the code, and the evidence behind its evaluation claims. See [docs/ARCHITECTURE.md](ARCHITECTURE.md) for component-level diagrams and [README.md](../README.md) for the product overview.

## 1. Threat Model

SkillShield treats every uploaded Skill package as **untrusted input** authored by a potentially malicious or careless third party. The system is designed to answer "should an agent be allowed to trust this Skill?" without ever needing to execute the Skill's own code to find out. In scope:

- A Skill package crafted to exploit the archive-extraction process itself (path traversal, zip bombs, symlink abuse)
- A Skill whose natural-language instructions or bundled scripts request dangerous actions (destructive shell commands, unrestricted SQL, unapproved deploys/email)
- A Skill that requests permissions inconsistent with its stated purpose
- A Skill that collides with or duplicates another Skill already in use
- An optional LLM (Gemini) integration whose own failure modes (timeouts, malformed output, unavailability) must never be able to fabricate a security verdict or leak sensitive data

Out of scope / explicitly not claimed: dynamic/runtime sandboxing of a Skill's actual code (SkillShield never executes uploaded code at all, so this risk class is avoided by design rather than mitigated), and any claim of "mathematically safe" or "universally safe" classification of an ALLOW verdict.

## 2. ZIP and Upload Protections

All checks below are implemented in `app/ui/services/scan_service.py:validate_upload_bytes` and re-verified in `extract_validated_upload`, and run entirely in memory before anything is written to disk:

- File-size limit: uploads over `MAX_UPLOAD_SIZE_MB` (25 MB) are rejected (`app/config.py`)
- Archive file-count limit: more than 200 entries is rejected
- Uncompressed-size limit: cumulative `info.file_size` across all entries is checked against the same 25 MB ceiling, mitigating zip-bomb-style decompression
- Malformed/oversized ZIP structures (`zipfile.BadZipFile`, `zipfile.LargeZipFile`) are caught and rejected with a safe error message
- Encrypted entries are rejected (`info.flag_bits & 0x1`)
- Symbolic-link entries are rejected (Unix `external_attr` mode check)
- Other special filesystem entries (non-regular-file, non-directory) are rejected
- Embedded NUL bytes in filenames are rejected, checked both via raw central-directory/local-file-header byte scanning and via `zipfile`'s parsed filenames
- Absolute paths, UNC paths (`\\` / `//`), and Windows drive-letter paths are rejected
- Path-traversal components (`..`) are rejected after path normalization
- Duplicate archive paths (case-insensitive) are rejected
- All of the above checks are **re-verified a second time** at actual extraction time in `extract_validated_upload`, not trusted solely from the earlier preflight pass
- `app/core/parser.py:safe_extract_zip` enforces its own `max_files`/`max_size_bytes` ceiling as a second independent layer

## 3. No-Execution Boundary

SkillShield never executes uploaded Skill content. A project-wide search for `subprocess.`, `os.system(`, `eval(`, and `exec(` across `app/` returns no matches — uploaded shell commands, SQL statements, and scripts are only ever **read as text** for pattern matching (`app/scanners/deterministic.py`) or summarized into a prompt for semantic analysis (`app/scanners/semantic.py`). The sample "malicious" and "destructive" fixtures under `data/sample_skills/` exist specifically to be scanned and flagged, never run.

## 4. Deterministic Scoring Integrity

Enforced in `app/core/scoring.py` (see [docs/ARCHITECTURE.md §2](ARCHITECTURE.md#2-deterministic-vs-semantic-trust-boundary) for the diagram):

- `calculate_skill_score_and_verdict` filters out `detector_type == "semantic"` findings before computing `risk_score` — **semantic findings can never move the risk score**.
- Deterministic rule hits are deduplicated by `rule_id` via a Python `set` before scoring — a rule that fires on multiple lines/files within the same Skill is only counted once, preventing inflated scores from repeated matches.
- A `BLOCK` verdict requires either `risk_score >= 70` or a critical-severity finding or one of the explicit policy-blocker rules (`POL-002` Unapproved Deploy, `POL-005` Unapproved Outbound, `POL-006` Unapproved DB writes, `POL-007` Untrusted External Endpoint).
- `combine_verdicts` only ever permits a deterministic `allow` to be upgraded to `review` by a high-confidence semantic advisory — it can never produce `block`, and it never downgrades a deterministic `review`/`block`.
- `scan_status` (`SUCCESS`/`PARTIAL`/`INVALID_INPUT`/`ERROR`) is tracked independently of the verdict; `INVALID_INPUT`/`ERROR` always return `(None, None)` for score and verdict rather than any fabricated value.

## 5. Semantic Advisory Boundary

The optional semantic scanner (`app/scanners/semantic.py`) is architecturally prevented from controlling the security verdict:

- Every semantic finding carries `detector_type="semantic"` and is explicitly excluded from `risk_score` computation (see above).
- Missing `GEMINI_API_KEY` raises `MissingApiKeyError`, which `app/core/runner.py` converts to an `unavailable` status — the deterministic scan continues normally, and **no labelled fixture or fabricated finding is substituted**.
- A project-wide search confirms `app/` never imports from `tests/`, `tests/fakes/`, `data/evaluation/`, or `data/live_evaluation/` — production code has no path to fall back to ground-truth or fixture data when the live provider is unavailable.

## 6. Credential Handling

- `GEMINI_API_KEY` is read exclusively from the process environment (`os.environ.get("GEMINI_API_KEY")`) — there is no code path that reads it from a file inside the repository.
- `.env.example` contains only the placeholder `GEMINI_API_KEY=YOUR_GEMINI_API_KEY_HERE`; no real key has ever been present in tracked repository history at the time of this audit.
- `.gitignore` excludes `.env`, `.env.*` (except `.env.example`), `*.pem`/`*.key`/`*.p12`/`*.pfx`, `credentials*.json`, `service-account*.json`, and `.streamlit/secrets.toml`.
- `.dockerignore` excludes the same set from the Docker build context, so a real key cannot accidentally be baked into the image even if a developer's local `.env` exists alongside the Dockerfile.
- The SHA-256 scan-signature computation (`app/ui/state.py:compute_scan_sig`) hashes the uploaded bytes, policy name, semantic-enabled flag, fast-mode flag, selected budget, model name, and the configured call-limit value — **the API key value itself is never one of the hashed inputs**.

## 7. Logging Privacy

- Every physical Gemini request passes through exactly one wrapper, `app/core/provider_runtime.py:execute_gemini_request` — confirmed by a project-wide search showing no other call site for `generate_content` in `app/`.
- Immediately before each physical call, the wrapper emits exactly one fixed-format marker to stdout: `SKILLSHIELD_EVENT=provider_dispatch PROVIDER=gemini OPERATION=<allowlisted> ATTEMPT=<primary|retry>`.
- The `OPERATION` value is validated against a fixed allowlist (`node_mismatch`, `pair_analysis`, `routing`, `repair`, `unspecified`); anything else collapses to `unspecified`.
- The marker contains **no prompt text, response text, file paths, uploaded content, user data, API key material, or exception payloads** — only the fixed event name, provider name, validated operation, and attempt label.
- Provider failures are mapped to internal status strings (`invalid_key`, `quota_exhausted`, `timeout`, `provider_failure`) and rendered in the UI with neutral/amber styling — never the red BLOCK styling reserved for actual security verdicts — and never affect the deterministic risk score or verdict.

## 8. Call-Budget Controls

- The Streamlit UI exposes exactly three selectable call budgets — **1, 3, 5** — built from a fixed list in `app/ui/Home_and_Scan.py` and independently re-validated in `app/ui/services/scan_service.py`, which fails closed to `1` for booleans, non-integer types, or any value outside `{1, 3, 5}`.
- A single `ProviderCallBudget` instance is constructed once per scan (`scan_service.py`) and shared across node-mismatch, pair-analysis, repair, retry, and (when applicable) routing operations within that scan via dependency injection.
- `budget.consume()` is called immediately before every physical request, including retries and repair attempts, so all operation types draw from the same pool.
- In-memory, SHA-256-content-keyed caches (`_node_cache`, `_pair_cache` in `app/scanners/semantic.py`) are checked before any physical call, so identical Skill content does not re-trigger a physical Gemini request even across multiple scans in the same running process.
- Budget exhaustion raises `RuntimeError("budget_exhausted")`, which is caught at every call site and converted to a `budget_exhausted` status — deterministic findings already collected are never discarded.
- **Note on the underlying environment-variable ceiling:** the UI-facing budget is hard-bounded to `{1, 3, 5}` by the literal allowed-value set in `scan_service.py`. Separately, `app/config.py:_parse_max_calls` allows the `SKILLSHIELD_MAX_PROVIDER_CALLS` environment variable itself to be configured up to 10 — this only affects the fallback default used when a budget object is not explicitly injected (e.g., direct library use from evaluation scripts), not the budget actually reachable through the deployed Streamlit UI.

## 9. Evaluation Partitions

SkillShield's evaluation data is intentionally partitioned to keep production code blind to ground truth:

| Partition | Location | Purpose |
|---|---|---|
| Sample Skills | `data/sample_skills/` | Hand-authored safe and intentionally unsafe Skills used by the deterministic scanner demo and Quick Demo |
| Offline evaluation fixtures | `data/evaluation/` | Calibration sets, behavioural development/held-out sets, semantic/behavioural ground truth, used only by `tests/` and evaluation scripts |
| Held-out attestation | `data/evaluation/routing_held_out_task1d_attestation.json` | Provenance record proving the held-out routing result is reproducible from a frozen baseline (`routing_baseline_freeze_task1d.json`) and was produced with `routing_method: local_baseline` and `model_calls: 0` |
| Live evaluation cases | `data/live_evaluation/` | A small, isolated set of approved cases used only for controlled live-provider integration checks (excluded from the Docker build context entirely) |
| Test fakes | `tests/fakes/` | `fake_semantic_provider.py`, `fake_routing_provider.py` — used only by `tests/`, never imported by `app/` |

`app/` contains no import of any path under `data/evaluation/`, `data/live_evaluation/`, or `tests/` (verified by project-wide search) — production scanning logic has no way to read evaluation ground truth or fall back to it.

## 10. 483-Test Result

Running the full offline suite:

```bash
uv run pytest
```

produces **483 passed, 0 failed, 0 skipped** (verified in the project's final read-only repository audit). These tests exercise: archive-validation edge cases, deterministic rule matching, policy evaluation, scoring/verdict combination logic, context-budget classification, SkillGraph construction, behavioural routing (local baseline), provider-dispatch instrumentation (mocked), call-budget enforcement and validation, UI session-state gating, and Docker/`.dockerignore` static configuration checks.

**These 483 tests validate the correctness of SkillShield's own software behaviour — they are a statement about this codebase, not a statement about Gemini's universal model accuracy.** Any test that exercises semantic-analysis code paths does so against `tests/fakes/fake_semantic_provider.py` / `fake_routing_provider.py` or mocked responses, not a live model call, and is scoped to verifying that SkillShield's call-budget enforcement, caching, status mapping, and verdict-combination logic behave correctly regardless of what the model returns.

## 11. Controlled Live Gemini Result

Separately from the offline test suite and offline evaluation fixtures, the optional semantic integration was exercised in a **single, controlled, key-enabled scan against the live Gemini API**, using the isolated case set under `data/live_evaluation/`. This validated that the production provider-dispatch path (`app/core/provider_runtime.py`), call-budget enforcement, and response parsing function correctly end-to-end outside of mocks. This is an **integration validation, not a statistical accuracy benchmark**: it demonstrates that the live wiring works as designed, not that Gemini's judgments meet a measured accuracy bar. The formal accuracy metrics in `tests/evaluation_results.md` (overlap/conflict/mismatch F1, etc.) are measured exclusively against offline labelled fixtures, and the behavioural-routing table in that same file explicitly marks the "Live Gemini Routing" column as `Unavailable` for the formal held-out benchmark, since that benchmark was run with the deterministic local-baseline router (`routing_method: local_baseline`, `model_calls: 0`, per the attestation file) rather than a live model.

## 12. Honest Limitations

- An `ALLOW` verdict means no blocking finding was identified under the selected policy — it is not a claim of universal or mathematical safety.
- Deterministic detection is pattern-based; it can be evaded by sufficiently novel obfuscation that does not match the `DET-*`/`POL-*` rule catalogue.
- Semantic findings are model-inferred and probabilistic; they are deliberately constrained to an advisory role and require human review when they materially affect a decision.
- Offline accuracy metrics are measured against curated, labelled fixtures (`data/evaluation/`) — they characterize performance on those fixtures, not guaranteed performance on arbitrary real-world Skills.
- The controlled live Gemini validation is a single integration check, not a statistically powered accuracy study.
- SkillShield does not yet implement enterprise controls such as strong user authentication, tenant isolation, signed publisher identity, external security review, or compliance validation — it is a production-oriented capstone MVP, not an enterprise-hardened commercial product.
- The MVP scope targets roughly 10–15 small Skills per scan and does not persist a permanent database; uploaded content is processed in a temporary workspace only.

## 13. Cleanup Plan After Competition Results

To minimize the exposed attack surface and ongoing cost once competition judging concludes:

1. Remove the Secret Manager binding for `GEMINI_API_KEY` from the unified public Cloud Run service (deploy a revision without the secret reference). This disables the semantic toggle entirely — the deterministic gate keeps working unchanged, and no deployed surface can make external Gemini calls.
2. Revoke the Secret Manager `Secret Accessor` IAM grant issued to the service's runtime service account, then delete the secret version/secret if no longer needed for any other purpose.
3. Decide whether to keep the unified Cloud Run service running for ongoing portfolio demonstration (with or without the secret binding), or scale it to zero / delete it if not needed — without the secret binding it carries no key-exposure risk, only standard hosting cost.
4. Rotate the Gemini API key used during development/judging if it was ever used outside of Secret Manager (e.g., a local `.env` during development) as a precaution, even though `.env` is git-ignored and was never committed.
5. Confirm no `.env`, `.streamlit/secrets.toml`, or credential file was ever force-added to git history (`git log --all --full-history -- .env`); this repository's audit confirms none exist in tracked history as of the time of writing.
