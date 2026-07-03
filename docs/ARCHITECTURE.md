# SkillShield Architecture

This document describes SkillShield's components, trust boundaries, and runtime data flow. It is grounded directly in the source under `app/`; see [README.md](../README.md) for the product-level overview.

## 1. Component Responsibilities

| Component | File | Responsibility |
|---|---|---|
| Streamlit entrypoint | `app/ui/Home_and_Scan.py` | Sidebar settings, upload handling, explicit-submit gating, result rendering |
| UI pages | `app/ui/pages/1-6_*.py` | Executive Results, Findings Explorer, SkillGraph, Context & Behaviour, Compare Versions, Evaluation & Trust |
| Scan service | `app/ui/services/scan_service.py` | Upload validation, archive extraction, budget validation, scan invocation |
| Comparison service | `app/ui/services/comparison_service.py` | Deterministic-only before/after version comparison |
| Trust service | `app/ui/services/trust_service.py` | Projects allowlisted calibration/attestation fields for the Evaluation & Trust page, with an explicit forbidden-key guard |
| Session state | `app/ui/state.py` | Session defaults, SHA-256 scan-signature computation, signature-based cache invalidation |
| Parser | `app/core/parser.py` | Safe ZIP extraction, `SKILL.md` parsing into normalized metadata |
| Deterministic scanner | `app/scanners/deterministic.py` | Pattern-based `DET-*` rule evaluation |
| Policy engine | `app/core/policy.py` | YAML policy evaluation, `POL-*` rule evaluation |
| Rule catalogue | `app/core/rules.py` | Severity/category metadata for every `DET-*`/`POL-*` rule |
| Semantic scanner | `app/scanners/semantic.py` | Optional Gemini-backed purpose/permission mismatch and pairwise overlap/conflict analysis, with in-memory SHA-256 result caching |
| Provider runtime | `app/core/provider_runtime.py` | The single Gemini call wrapper, `ProviderCallBudget`, retry/backoff, dispatch-marker emission |
| Routing engine | `app/core/routing.py` | `LocalBaselineRouter`, `SkillShieldAssistedRouter`, `GeminiAssistedRouter` for behavioural activation testing |
| Context analyzer | `app/core/context.py` | Token estimation and progressive-disclosure classification |
| SkillGraph engine | `app/core/graph.py` | Builds the Skill relationship graph from shared tools + semantic overlap/conflict |
| Scoring engine | `app/core/scoring.py` | Deterministic risk score, verdict, and deterministic/semantic verdict combination |
| Scan runner | `app/core/runner.py` | Orchestrates the full pipeline end to end and assembles the final report |
| Config | `app/config.py` | Path resolution, temp-dir resolution, Gemini client construction, `SKILLSHIELD_MAX_PROVIDER_CALLS` parsing |

## 2. Deterministic vs. Semantic Trust Boundary

This is the central architectural invariant in SkillShield, enforced in `app/core/scoring.py`:

```mermaid
flowchart LR
    DetFindings["Deterministic findings<br/>(DET-* rules)"] --> Score["risk_score<br/>(sum of unique rule severities)"]
    PolFindings["Policy findings<br/>(POL-* rules)"] --> Score
    Score --> DetVerdict["Deterministic verdict<br/>allow / review / block"]

    SemFindings["Semantic findings<br/>(Gemini, advisory)"] -.never scored.-> Score
    SemFindings -->|"high-confidence review signal only"| Combine["combine_verdicts()"]
    DetVerdict --> Combine
    Combine --> Final["Final verdict"]

    style SemFindings stroke-dasharray: 5 5
```

Rules enforced by `app/core/scoring.py`:

- `calculate_skill_score_and_verdict` explicitly filters out `detector_type == "semantic"` findings before computing `risk_score` — semantic findings cannot move the score.
- Deterministic rule hits are deduplicated by `rule_id` (a Python `set`) before scoring, so a rule firing multiple times for the same Skill is only counted once.
- `combine_verdicts` is a one-way ratchet: a deterministic `block` or `review` is returned unchanged; a deterministic `allow` can be upgraded to `review` only when a high-confidence semantic advisory says so. **Semantic findings can never produce `block`.**
- `scan_status` (`SUCCESS` / `PARTIAL` / `INVALID_INPUT` / `ERROR`) is computed independently of the verdict; invalid input always returns `(None, None)` for score/verdict rather than a fabricated result.

## 3. Unified Public Cloud Run Deployment

```mermaid
flowchart TB
    subgraph Unified["Unified public Cloud Run service (single service, single image)"]
        SecretMgr["Google Secret Manager<br/>(GEMINI_API_KEY secret, pinned version)"]
        IAM["IAM: Secret Accessor role<br/>scoped to this service's runtime SA only"]
        App["SkillShield container"]
        SecretMgr --> IAM --> App
        App --> ModeOff["Semantic analysis OFF (default)<br/>Deterministic scanner + policy engine<br/>+ SkillGraph (shared-tool edges)<br/>+ context-budget analysis<br/>No provider call is ever made"]
        App --> ModeOn["Semantic analysis ON (explicit user opt-in per scan)<br/>Deterministic + policy analysis still run first<br/>+ advisory Gemini semantic findings<br/>bounded by the per-scan call budget"]
    end
```

One public Cloud Run service runs the container image built from the repository's [`Dockerfile`](../Dockerfile). The `GEMINI_API_KEY` secret is always mounted, but it only makes the sidebar toggle *available* — semantic execution requires an explicitly injected semantic scanner, created only when the user enables semantic mode for that scan (`app/ui/services/scan_service.py` → `app/core/runner.py:run_scan_package`). Key presence alone never dispatches a provider request, and all semantic code paths fail closed to a disabled/`unavailable` state when the key is absent or the toggle is off. There is no separate build, branch, image, or service for the semantic configuration.

## 4. Secret Manager and IAM Flow (Conceptual)

```mermaid
sequenceDiagram
    participant Deployer
    participant SM as Secret Manager
    participant CR as Cloud Run (unified public service)
    participant App as SkillShield container

    Deployer->>SM: Create secret (Gemini API key value)
    Deployer->>CR: Configure revision to mount secret as GEMINI_API_KEY env var
    Deployer->>SM: Grant Secret Accessor role to CR's runtime service account only
    Note over CR,App: Container starts, no key in image, no key in build logs
    SM-->>CR: Inject secret value as environment variable at container start
    CR-->>App: GEMINI_API_KEY available in process environment only
    App->>App: Key presence enables the semantic toggle only —<br/>dispatch requires explicit per-scan user opt-in
```

No real secret name, project ID, or service-account identifier is implied by this repository — the diagram describes the integration pattern only, consistent with the conceptual explanation in [README.md](../README.md#google-secret-manager-deployment-conceptual).

## 5. Context and SkillGraph Pipeline

```mermaid
flowchart LR
    Metadata["Parsed Skill metadata<br/>(app/core/parser.py)"] --> CtxAnalyzer["Context-Budget Analyzer<br/>app/core/context.py"]
    CtxAnalyzer --> Components["Per-component token counts<br/>always_loaded / loaded_when_required / manual_only"]
    Components --> Classification["LOW / MODERATE / HIGH / POLICY_EXCEEDED<br/>(vs. policy token limits)"]

    Metadata --> GraphEngine["SkillGraph Engine<br/>app/core/graph.py"]
    SemanticPairs["Pairwise semantic overlap/conflict<br/>(optional, advisory)"] -.-> GraphEngine
    GraphEngine --> Edges["Edges: shared_tools,<br/>overlap_class, conflict_types"]
    Edges --> GraphUI["SkillGraph page<br/>app/ui/pages/3_SkillGraph.py"]
    Classification --> ContextUI["Context & Behaviour page<br/>app/ui/pages/4_Context_and_Behaviour.py"]
```

The SkillGraph always has shared-tool edges available from deterministic metadata alone; overlap/conflict edges are populated only when semantic mode produced a result for that pair (otherwise the pair is recorded as `not_candidate` / `skipped_fast_mode` / `skipped_call_limit` / `unavailable`).

## 6. Provider Call-Budget and Caching Flow

```mermaid
sequenceDiagram
    participant UI as Home_and_Scan.py
    participant Svc as ScanService
    participant Runner as runner.py
    participant Sem as semantic.py
    participant Budget as ProviderCallBudget
    participant Wrapper as provider_runtime.execute_gemini_request
    participant Gemini as Gemini API

    UI->>Svc: Run Security Scan (explicit click only)
    Svc->>Svc: validate selected_budget in {1,3,5}, fail closed to 1 otherwise
    Svc->>Budget: construct ONE ProviderCallBudget(limit=validated_budget)
    Svc->>Runner: run_scan_package(..., budget=budget)
    Runner->>Sem: analyze_node_mismatch(..., budget) / analyze_pair(..., budget)
    Sem->>Sem: check SHA-256 content cache (_node_cache / _pair_cache)
    alt cache hit
        Sem-->>Runner: cached result, analysis_status="cached" (no physical call)
    else cache miss
        Sem->>Wrapper: execute_gemini_request(..., budget, operation=...)
        Wrapper->>Budget: consume() — raises budget_exhausted if limit reached
        Wrapper->>Wrapper: emit SKILLSHIELD_EVENT=provider_dispatch marker
        Wrapper->>Gemini: client.models.generate_content(...)
        Gemini-->>Wrapper: response
        Wrapper-->>Sem: parsed text
    end
    Runner->>Runner: route() also shares the same budget object (node/pair/repair/retry/routing)
    Runner-->>UI: report (scoring driven by deterministic findings only)
```

The same `budget` instance created once per scan in `scan_service.py` is threaded through node-mismatch, pair-analysis, repair, retry, and (when behavioural test cases are part of the scan) routing calls inside `run_scan_package`, so a single scan can never exceed its selected budget across these operation types.

## 7. Failure and Fallback Behaviour

| Condition | Behaviour |
|---|---|
| `GEMINI_API_KEY` missing, semantic mode requested | `MissingApiKeyError` raised in `semantic.py`, caught in `runner.py`, status becomes `unavailable` — no fabricated finding, deterministic scan proceeds normally |
| Call budget exhausted mid-scan | `RuntimeError("budget_exhausted")` caught at every call site, status becomes `budget_exhausted`, deterministic results are preserved |
| Gemini returns malformed JSON | One repair attempt is made (`operation="repair"`, consumes one more budget unit); if it still fails, status becomes `failed` |
| Gemini API error (429/5xx) | Up to one manual retry with backoff (`provider_runtime.py`), then mapped to `timeout` / `quota_exhausted` / `invalid_key` / `provider_failure` |
| Invalid upload (corrupt ZIP, path traversal, oversized archive) | `scan_status="INVALID_INPUT"`, score/verdict are `None` — never a fabricated risk value |
| Partial parse failure (some Skills parse, others don't) | `scan_status="PARTIAL"`, successfully parsed Skills still receive full deterministic scoring |
| Any provider failure | Reported with neutral/amber UI styling, never the BLOCK (red) styling reserved for actual security verdicts |

See [docs/SECURITY_AND_EVALUATION.md](SECURITY_AND_EVALUATION.md) for the security-specific analysis of these same boundaries.
