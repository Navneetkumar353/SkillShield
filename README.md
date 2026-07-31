#  SkillShield

**A pre-deployment security, quality, and compatibility gate for AI Agent Skills.**

> Scan Agent Skills before agents trust them.

**Capstone track:** Agents for Business

[![Tests](https://img.shields.io/badge/tests-483%20passed-brightgreen)]()
[![Python](https://img.shields.io/badge/python-3.12-blue)]()

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Business Value](#business-value)
- [Why Agent Skills Require Pre-Deployment Inspection](#why-agent-skills-require-pre-deployment-inspection)
- [System Capabilities](#system-capabilities)
- [ALLOW / REVIEW / BLOCK](#allow--review--block)
- [Architecture Overview](#architecture-overview)
- [Scan Workflow](#scan-workflow)
- [Deterministic Scanner and Policy Engine](#deterministic-scanner-and-policy-engine)
- [Semantic Compatibility Analysis](#semantic-compatibility-analysis-optional)
- [SkillGraph](#skillgraph)
- [Context-Budget and Progressive-Disclosure Analysis](#context-budget-and-progressive-disclosure-analysis)
- [Behavioural Activation and Regression Evaluation](#behavioural-activation-and-regression-evaluation)
- [Optional Gemini Integration](#optional-gemini-integration)
- [Unified Public Deployment](#unified-public-deployment)
- [Provider Call Budgets](#provider-call-budgets)
- [Local Installation](#local-installation)
- [Running the App](#running-the-app)
- [Docker](#docker)
- [Optional GEMINI_API_KEY Configuration](#optional-gemini_api_key-configuration)
- [Google Secret Manager Deployment (Conceptual)](#google-secret-manager-deployment-conceptual)
- [Repository Structure](#repository-structure)
- [Evaluation Evidence](#evaluation-evidence)
- [Controlled Live Gemini Validation](#controlled-live-gemini-validation)
- [Demonstrated Course Concepts](#demonstrated-course-concepts)
- [Limitations](#limitations)
- [Security and Privacy Guarantees](#security-and-privacy-guarantees)
- [Live Demo Packages](#live-demo-packages)
- [Screenshots](#screenshots)
- [Links and Media](#links-and-media)
- [License](#license)

---

## Problem Statement

Agent Skills package reusable instructions, scripts, references, and tool permissions that extend what an AI agent can do. Today it is easy to author or invoke a Skill (`/skill-name`), but there is no dependable validation layer before that Skill is trusted and run.

A Skill can still:

- Contain dangerous or destructive instructions
- Request permissions unrelated to its stated purpose
- Access secrets or environment variables unnecessarily
- Reach untrusted external endpoints
- Trigger production changes without human approval
- Reference missing files or scripts
- Conflict with organisation policy
- Overlap with other Skills and create activation ambiguity
- Consume excessive context-window space
- Behave differently after an update

As teams accumulate Skills from multiple authors and third parties, manual review does not scale.

## Business Value

Agent Skills are starting to behave like software packages, but they lack the equivalent of package validation, security scanning, permission review, regression testing, and CI quality gates that mature software ecosystems rely on. SkillShield gives a team:

- A single pre-deployment gate that produces an evidence-backed **ALLOW / REVIEW / BLOCK** decision for any uploaded Skill or Skill bundle
- Deterministic, policy-as-code enforcement for the findings that matter most — so a security decision never depends solely on an LLM's mood
- A compatibility view (SkillGraph) that shows whether a new Skill collides with or duplicates an existing one before it ships
- A context-budget report so teams can see what a Skill costs an agent's context window before they install it
- A repeatable before/after comparison so a fixed Skill can be proven safer, not just "probably fine"

## Why Agent Skills Require Pre-Deployment Inspection

Unlike a typical library dependency, a Skill is consumed directly by an LLM-driven agent and can carry natural-language instructions that look benign but encode destructive or scope-exceeding behaviour (e.g. an "automatic deployer" Skill that pushes to production without an approval step, or a "database assistant" Skill with unrestricted `DROP TABLE` access). Static code scanners are not built for this; SkillShield treats the SKILL.md, its scripts, and its declared permissions as the artifact to be inspected before an agent is ever allowed to load it.

## System Capabilities

| Capability | Description |
|---|---|
| Safe archive handling | Validates and extracts uploaded `.zip`/`.md` Skill packages without executing any uploaded code |
| Deterministic scanner | Pattern-based detection of destructive commands, secret access, unsafe SQL, unapproved email/deploy actions, outdated dependencies, and external endpoints |
| Policy engine | YAML policy-as-code evaluation (human-approval requirements, trusted domains, blocked shell commands, context-budget limits) |
| Semantic analysis (optional) | Gemini-backed purpose/permission mismatch detection and Skill-pair overlap/conflict analysis, advisory only |
| SkillGraph | Interactive relationship graph showing shared tools, overlap, and conflicts across an uploaded Skill bundle |
| Context-budget analysis | Token estimation per Skill with `low` / `moderate` / `high` / `exceeded` classification and progressive-disclosure guidance |
| Behavioural evaluation | Local-baseline and (optionally) Gemini-assisted activation routing, with positive/negative/ambiguous/collision test cases |
| Version comparison | Deterministic before/after diff of findings, permissions, tools, and risk score between two Skill versions |
| Reporting | JSON exports, downloadable from the Streamlit UI |

## ALLOW / REVIEW / BLOCK

| Verdict | Meaning |
|---|---|
| **ALLOW** | No blocking finding was identified under the selected policy. SkillShield never executes uploaded code, and routing selection does not grant execution permission. |
| **REVIEW** | The Skill has warnings, ambiguity, overlap, or other concerns that require a human decision. |
| **BLOCK** | A critical security or policy issue was found — e.g. a destructive command, unapproved production deploy, or unapproved database write. |

The verdict is always driven by **deterministic findings and policy rules**. Optional semantic (Gemini) findings are advisory: they can at most upgrade an `ALLOW` to a `REVIEW` when confidence is high, and can **never** independently produce a `BLOCK`. See [docs/SECURITY_AND_EVALUATION.md](docs/SECURITY_AND_EVALUATION.md) for the full verdict-integrity explanation.

## Architecture Overview

```mermaid
flowchart TB
    User["User / Browser"] -->|Upload .zip or .md| UI["Streamlit UI<br/>app/ui/Home_and_Scan.py"]

    subgraph Service["SkillShield Service (Cloud Run container)"]
        UI --> ScanSvc["ScanService<br/>app/ui/services/scan_service.py"]
        ScanSvc --> Validate["Archive validation<br/>size / count / traversal / encryption checks"]
        Validate --> Parser["Skill Parser<br/>app/core/parser.py"]
        Parser --> Runner["Scan Runner<br/>app/core/runner.py"]

        Runner --> Det["Deterministic Scanner<br/>app/scanners/deterministic.py"]
        Runner --> Policy["Policy Engine<br/>app/core/policy.py"]
        Runner --> Context["Context-Budget Analyzer<br/>app/core/context.py"]
        Runner --> Graph["SkillGraph Engine<br/>app/core/graph.py"]
        Runner --> Routing["Behavioural Router<br/>app/core/routing.py"]
        Runner -.optional.-> Semantic["Semantic Scanner<br/>app/scanners/semantic.py"]

        Det --> Scoring["Scoring & Verdict Engine<br/>app/core/scoring.py"]
        Policy --> Scoring
        Semantic -.advisory only.-> Scoring

        Scoring --> Report["Scan Report"]
        Graph --> Report
        Context --> Report
        Routing --> Report
        Report --> UI
    end

    Semantic -->|"execute_gemini_request()<br/>shared ProviderCallBudget"| Provider["app/core/provider_runtime.py"]
    Provider -.only if GEMINI_API_KEY set.-> Gemini["Gemini API<br/>(private network path)"]

    classDef optional stroke-dasharray: 5 5
    class Semantic,Provider,Gemini optional
```

Dashed paths are only active when `GEMINI_API_KEY` is configured **and** the user explicitly enables semantic mode for that scan. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component-level detail and trust boundaries.

## Scan Workflow

1. User uploads a Skill `.zip` (one or more Skills) or a standalone `.md` file.
2. `ScanService.validate_upload_bytes` performs in-memory archive validation (size, file count, path traversal, encryption, symlinks, duplicates) before anything is written to disk.
3. `ScanService.extract_validated_upload` extracts into an isolated temporary workspace.
4. `app/core/parser.py` parses each `SKILL.md` into normalized metadata.
5. `app/scanners/deterministic.py` runs pattern-based checks; `app/core/policy.py` evaluates the active YAML policy.
6. If semantic mode is enabled and a key is configured, `app/scanners/semantic.py` runs purpose/permission and pairwise overlap/conflict analysis under a shared call budget.
7. `app/core/graph.py` builds the Skill relationship graph; `app/core/context.py` estimates token cost.
8. `app/core/scoring.py` aggregates deterministic + policy findings into a risk score and verdict; semantic findings are layered in as advisory only.
9. The report is rendered in the Streamlit UI (Executive Results, Findings Explorer, SkillGraph, Context & Behaviour, Compare Versions, Evaluation & Trust pages) and is available as a JSON export.

## Deterministic Scanner and Policy Engine

The deterministic scanner (`app/core/rules.py`, `app/scanners/deterministic.py`) matches a fixed catalogue of `DET-*` rules — destructive shell commands, secret/credential access, destructive SQL, unapproved automated email, external-endpoint detection, outdated dependencies, and consequential deploy actions. The policy engine (`app/core/policy.py`) evaluates those findings against an uploaded or selected YAML policy (`data/policies/default_enterprise_policy.yaml`) and raises `POL-*` findings — e.g. an unapproved production deploy, an unapproved database write, or use of an endpoint outside the policy's trusted-domain allowlist. `app/core/scoring.py` sums **unique** rule hits (a rule is never scored twice for the same Skill) using fixed severity weights, and treats any critical finding or explicit policy-blocker rule (`POL-002`, `POL-005`, `POL-006`, `POL-007`) as an automatic `BLOCK`.

## Semantic Compatibility Analysis (Optional)

When `GEMINI_API_KEY` is configured and semantic mode is explicitly enabled for a scan, `app/scanners/semantic.py` asks Gemini two narrowly scoped questions per Skill / Skill pair:

- **Purpose-permission mismatch** — does the Skill's stated purpose match the permissions and tools it requests?
- **Overlap and conflict** — do two Skills in the same bundle overlap in responsibility or contain conflicting instructions?

Every semantic finding is labeled with a confidence level and is explicitly advisory: it feeds the SkillGraph and can at most upgrade an `ALLOW` to a `REVIEW`, never to a `BLOCK` (see [ALLOW / REVIEW / BLOCK](#allow--review--block)).

## SkillGraph

`app/core/graph.py` builds a node-and-edge relationship graph across all Skills in an uploaded bundle. Edges are derived from shared tool usage (`shared_tools`) and, when semantic mode is enabled, from overlap (`unrelated` / `partially_overlapping` / `strongly_overlapping`) and conflict-type findings. This lets a reviewer see at a glance whether a newly uploaded Skill duplicates or contradicts an existing one.

## Context-Budget and Progressive-Disclosure Analysis

`app/core/context.py` estimates token cost per Skill component and classifies the result as `LOW`, `MODERATE`, `HIGH`, or `POLICY_EXCEEDED` against the policy's configured token budgets. Components are bucketed into `always_loaded`, `loaded_when_required`, and `manual_only` load modes, surfacing how much of a Skill's footprint could be deferred via progressive disclosure rather than always consuming context.

## Behavioural Activation and Regression Evaluation

`app/core/routing.py` implements a `LocalBaselineRouter` (deterministic activation scoring against configurable thresholds) and an optional `GeminiAssistedRouter`/`SkillShieldAssistedRouter` for semantic-assisted activation. Generated positive, negative, ambiguous, and collision test prompts are evaluated to measure whether a Skill activates correctly and whether two Skills collide on the same prompt. The same machinery powers before/after version comparison (`app/core/runner.py:compare_skill_versions`, surfaced through the Compare Versions page) for regression detection across Skill versions.

## Optional Gemini Integration

Gemini is **never required**. Deterministic scanning, policy evaluation, SkillGraph (shared-tool edges), and context-budget analysis all function fully without any API key. When a key is present, the user must still explicitly enable "Enable Semantic Scans" in the sidebar for that scan — enabling the toggle, changing the call-budget selector, uploading a file, or a page rerender never by themselves trigger a Gemini call. Only pressing **Run Security Scan** can dispatch a provider request, and every physical request passes through one shared wrapper (`app/core/provider_runtime.py:execute_gemini_request`) that enforces a call budget and emits a privacy-safe dispatch marker before each call.

## Unified Public Deployment

> **Hosted demo status:** The public Cloud Run demo was decommissioned after the competition to avoid ongoing Google Cloud billing. The project remains fully reproducible locally using the included [Docker setup](#docker) and [demo packages](#live-demo-packages).

SkillShield is designed to run as a single unified service supporting both scan modes from the same container image:

- **Semantic analysis OFF (default)** — every scan runs the full deterministic scanner, policy engine, SkillGraph (shared-tool edges), context-budget analysis, and behavioural evaluation. No external LLM provider is ever contacted in this mode.
- **Semantic analysis ON (explicit opt-in)** — the user enables "Enable Semantic Scans" in the sidebar and selects a per-scan call budget before pressing **Run Security Scan**. Deterministic and policy analysis still run first; Gemini then adds advisory semantic findings that cannot alter the deterministic risk score or independently issue a BLOCK.

`GEMINI_API_KEY` is injected into the service through Google Secret Manager (see below), but **key presence alone never triggers a provider call**. Semantic execution is gated on an explicitly injected semantic scanner created only when the user opts in for that scan (`app/ui/services/scan_service.py` → `app/core/runner.py`); enabling the toggle, changing the budget, uploading a file, page navigation, report export, and browser reruns never dispatch a request by themselves.

## Provider Call Budgets

Every scan that uses semantic mode is bounded by a `ProviderCallBudget` (`app/core/provider_runtime.py`) shared across node-mismatch, pair-analysis, repair, retry, and routing calls within that scan. When semantic mode is enabled, the sidebar shows a **Call Budget (requests)** selector (hidden while semantic mode is off) whose options are derived from the `SKILLSHIELD_MAX_PROVIDER_CALLS` hard cap — with the deployed cap of 5 the selectable budgets are **1, 3, or 5** physical Gemini requests per scan, defaulting to **1** — and the sidebar reports the selected budget before the scan runs. Identical-content node/pair analyses are served from an in-memory SHA-256-keyed cache so unchanged Skill content does not re-trigger a physical call across scans. If the budget is exhausted mid-scan, remaining semantic operations fail safely to an `unavailable`/`budget_exhausted` status without discarding deterministic results.

## Local Installation

Requires **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone <repository-url>
cd SkillShield
uv sync
```

`uv sync` installs the dependencies declared in `pyproject.toml` (`streamlit`, `pydantic`, `pyyaml`, `tiktoken`, `pyvis`, `google-genai`, `pytest`) using the pinned `uv.lock`.

## Running the App

```bash
uv run streamlit run app/ui/Home_and_Scan.py
```

This is the same entrypoint module the production container runs (see `Dockerfile`). Streamlit will open the app at `http://localhost:8501` by default. Semantic mode stays unavailable until you export `GEMINI_API_KEY` first (see below).

To run the automated test suite locally:

```bash
uv run pytest
```

## Docker

The repository's [`Dockerfile`](Dockerfile) builds a two-stage image (`uv`-managed dependency layer + slim Python 3.12 runtime) that runs as a non-root user and listens on the Cloud Run-style `$PORT` variable (defaulting to `8080`):

```bash
docker build -t skillshield .
docker run -p 8080:8080 skillshield
```

Then open `http://localhost:8080`. To enable semantic mode inside the container, pass the key at run time rather than baking it into the image:

```bash
docker run -p 8080:8080 -e GEMINI_API_KEY=your-key-here skillshield
```

The image's `.dockerignore` excludes `.env*`, `.streamlit/secrets*`, all PEM/key/credential-shaped files, the full `tests/` tree, and `data/evaluation/` / `data/live_evaluation/` (with three explicit, named exceptions for the public trust/attestation artifacts used by the Evaluation & Trust page).

## Optional GEMINI_API_KEY Configuration

SkillShield reads `GEMINI_API_KEY` exclusively from the process environment — it is never read from a file checked into the repository, never logged, and never included in the scan-signature hash used for UI caching. To configure it locally, copy the example file and fill in your own key:

```bash
cp .env.example .env
# edit .env and set GEMINI_API_KEY=<your key>
```

`.env` is git-ignored (see `.gitignore`) and is also excluded from the Docker build context (see `.dockerignore`). `.env.example` itself only ever contains the placeholder `GEMINI_API_KEY=YOUR_GEMINI_API_KEY_HERE` and an optional `SKILLSHIELD_MAX_PROVIDER_CALLS` cap — never a real key.

## Google Secret Manager Deployment (Conceptual)

The unified public service uses the following pattern (no project-specific IDs implied below):

1. Store the Gemini API key as a secret in Google Secret Manager rather than as a plaintext Cloud Run environment variable.
2. Grant the Cloud Run service's runtime service account the `Secret Manager Secret Accessor` role on that secret only — not on the whole project.
3. Mount the secret into the Cloud Run revision as the `GEMINI_API_KEY` environment variable using Cloud Run's native Secret Manager integration (pinned to a specific enabled secret version), so the key is injected at container start and never appears in the image, in build logs, or in source control.
4. Rely on the application's explicit opt-in gating for semantic execution: the key being mounted enables the sidebar toggle, but no Gemini request is dispatched unless the user enables semantic mode for a scan, and every request is bounded by the per-scan call budget and the `SKILLSHIELD_MAX_PROVIDER_CALLS` hard cap.

This document intentionally does not include a real secret name, project ID, or service account identifier — none are required to understand or reproduce the pattern.

## Repository Structure

```text
SkillShield/
├── app/
│   ├── config.py                  # paths, temp-dir resolution, Gemini client/model config
│   ├── core/
│   │   ├── context.py             # context-budget analyzer
│   │   ├── graph.py               # SkillGraph relationship engine
│   │   ├── models.py              # Pydantic schemas
│   │   ├── parser.py              # safe archive extraction + SKILL.md parsing
│   │   ├── policy.py              # YAML policy-as-code engine
│   │   ├── provider_runtime.py    # shared Gemini call wrapper + ProviderCallBudget
│   │   ├── routing.py             # local-baseline + Gemini-assisted activation routing
│   │   ├── rules.py               # deterministic + policy rule catalogue
│   │   ├── runner.py              # scan orchestration
│   │   └── scoring.py             # risk scoring + verdict aggregation
│   ├── prompts/                   # Gemini prompt templates (purpose/permission, pair, routing)
│   ├── scanners/
│   │   ├── deterministic.py       # pattern-based security/quality checks
│   │   └── semantic.py            # optional Gemini-backed semantic analysis
│   └── ui/
│       ├── Home_and_Scan.py       # main Streamlit entrypoint
│       ├── pages/                 # Executive Results, Findings Explorer, SkillGraph,
│       │                          #   Context & Behaviour, Compare Versions, Evaluation & Trust
│       ├── components/            # cards, graph rendering, theme, exports
│       ├── services/              # ScanService, ComparisonService, TrustService
│       └── state.py                # session state + SHA-256 scan signature
├── data/
│   ├── demo_fixtures/             # small zips used by the in-app Quick Demo
│   ├── evaluation/                # offline calibration / held-out evaluation artifacts
│   ├── live_evaluation/           # isolated, evaluation-only controlled-test cases
│   ├── policies/                  # default_enterprise_policy.yaml
│   └── sample_skills/             # safe and intentionally unsafe sample SKILL.md fixtures
├── demo/                          # ready-to-upload demo packages + walkthrough (demo/README.md)
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SECURITY_AND_EVALUATION.md
│   └── media/                     # screenshots used in this README
├── tests/                         # 483 automated tests + evaluation/regression scripts
├── Dockerfile
├── .dockerignore
├── .env.example
├── LICENSE
├── pyproject.toml
└── uv.lock
```

## Evaluation Evidence

SkillShield is validated by **483 automated tests** (`uv run pytest`), covering deterministic scanning, policy evaluation, scoring/verdict integrity, archive-safety validation, context-budget estimation, SkillGraph construction, behavioural routing, provider-dispatch instrumentation, call-budget enforcement, and UI gating logic. **These 483 tests validate the correctness of SkillShield's own software behaviour — they are not a claim about universal Gemini model accuracy**, which is inherently probabilistic and outside SkillShield's control.

Separately, `tests/evaluation_results.md` documents offline evaluation metrics over the project's labelled fixture sets, including context-budget statistics, behavioural-routing accuracy for the deterministic `LocalBaselineRouter`/`SkillShieldAssistedRouter` against an offline fixture-routing baseline, version-regression pass rates, and offline semantic-analysis metrics (overlap/conflict/mismatch F1) measured against held-out ground-truth fixtures under `data/evaluation/`. A formal held-out routing evaluation is recorded with full provenance in `data/evaluation/routing_held_out_task1d_attestation.json`, attesting that the held-out result is reproducible from a frozen baseline and was produced via the deterministic local-baseline router (no model calls).

These offline metrics describe behaviour against curated fixtures, not live, open-ended Gemini output — see the next section for the distinction.

## Controlled Live Gemini Validation

Separately from the fixture-based offline evaluation above, the optional semantic integration was exercised against the live Gemini API in a small, controlled, key-enabled scan to validate that the end-to-end provider-dispatch path (`app/core/provider_runtime.py`, call-budget enforcement, and result parsing) functions correctly outside of mocked tests. **This is a single controlled integration validation, not a statistically meaningful accuracy benchmark** — it demonstrates that the optional Gemini path works as designed, not that Gemini's semantic judgments meet any particular accuracy threshold. Treat the offline fixture metrics above as the source of truth for measured accuracy, and this validation as evidence that the live wiring is functional.

## Demonstrated Course Concepts

1. **Agent Skills** — SkillShield's entire subject matter is the inspection, parsing, and evaluation of Agent Skill packages (`SKILL.md` + scripts/references) prior to agent use.
2. **Security features** — deterministic pattern-based detection, policy-as-code enforcement, archive-safety validation, no-execution boundary, and a strict separation between deterministic verdict authority and advisory semantic findings.
3. **Deployability** — a non-root, two-stage Docker image deployed as a single unified public Google Cloud Run service, with `$PORT`-aware startup and Secret Manager-based key injection.
4. **Antigravity development workflow** — this project was built using the Antigravity agentic development workflow, following a frozen specification and milestone-based build plan.

## Limitations

- SkillShield does not claim universal or mathematical safety guarantees for any Skill it ALLOWs.
- Deterministic detection is pattern-based and can miss novel obfuscation techniques.
- Semantic findings are model-inferred, advisory, and require human review when they materially affect a decision — they are explicitly prevented from independently producing a BLOCK.
- The MVP supports roughly 10–15 small Skills per scan and does not persist a permanent database.
- This is a capstone-grade, production-oriented MVP, not an enterprise-hardened commercial product — it does not yet provide strong user authentication, tenant isolation, enterprise audit storage, signed publisher identity, stronger sandboxing, external security review, or compliance validation.
- Offline evaluation metrics are measured against curated fixtures, not a large-scale live benchmark; the controlled live Gemini validation referenced above is a single integration check, not an accuracy study.

## Security and Privacy Guarantees

- Uploaded Skill content (scripts, shell commands, SQL) is **never executed** — SkillShield performs static inspection only.
- Archive validation rejects path traversal, encrypted entries, symlinks, NUL-byte filenames, absolute/UNC/drive-letter paths, oversized archives, and excessive file counts before any extraction occurs.
- `GEMINI_API_KEY` is read only from the environment, is never logged, never appears in the SHA-256 scan-signature hash, and is excluded from the Docker build context and from `.gitignore`d local files.
- Every physical Gemini call passes through a single instrumented wrapper that emits a privacy-safe dispatch marker (provider, operation, primary/retry attempt only) — no prompts, responses, file paths, or exception payloads are logged.
- Deterministic findings and policy rules — never semantic findings — control risk score and BLOCK decisions.

## Live Demo Packages

The [`demo/`](demo/) folder contains ready-to-upload packages for demonstrating both modes on the live application — see [demo/README.md](demo/README.md) for step-by-step instructions:

- `demo/deterministic/mixed_security_demo.zip` — six labelled skills producing a deterministic **BLOCK** verdict (risk 45/100, 12 findings) with semantic mode OFF.
- `demo/semantic/unsafe-code-reviewer.zip` — a single skill producing a **REVIEW** verdict (deterministic risk 10/100) with `POL-001` plus the advisory semantic finding `SEM-003` when semantic mode is explicitly enabled with a call budget of 1.
- `demo/policy/default_enterprise_policy.yaml` — the enterprise policy used by both demos.

## Screenshots

All screenshots were captured from the live unified deployment.

**Unified architecture** — deterministic analysis is the always-on authority; Gemini is an optional, advisory layer on the same public service:

![SkillShield unified architecture](docs/media/skillshield-architecture.png)

**Home and Scan** — upload or one-click demo load, policy selection, and the semantic toggle (off by default):

![Home and Scan page](docs/media/home-and-scan.png)

**Deterministic Executive Results** — the Mixed Security Demo scan ends in BLOCK with risk 45/100; the semantic provider stays `configured_disabled`:

![Deterministic executive results](docs/media/deterministic-results.png)

**Findings Explorer** — 12 evidence-backed deterministic and policy findings across the six demo skills:

![Findings Explorer](docs/media/findings-explorer.png)

**Semantic case study (`unsafe_code_reviewer`)** — with semantic mode enabled (budget 1), the scan returns REVIEW with deterministic risk 10/100:

![Semantic executive results](docs/media/semantic-results.png)

**Advisory semantic finding** — `POL-001` (deterministic policy violation) alongside `SEM-003` (purpose–permission mismatch, Origin: Semantic). The advisory finding cannot alter the deterministic risk score:

![POL-001 and SEM-003 findings](docs/media/semantic-case-study.png)

**SkillGraph** — shared-tool and permission relationships between the scanned skills:

![SkillGraph compatibility map](docs/media/skillgraph.png)

## Links and Media

- **Hosted demo (Decommissioned):** `https://skillshield-service-383529450218.asia-south1.run.app/` *(The public Cloud Run demo was decommissioned after the competition to avoid ongoing Google Cloud billing. The project remains fully reproducible locally using the included [Docker setup](#docker) and [demo packages](#live-demo-packages)).*
- **Demo packages and walkthrough:** [demo/README.md](demo/README.md) (`demo/deterministic/mixed_security_demo.zip` & `demo/semantic/unsafe-code-reviewer.zip`)

See also [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SECURITY_AND_EVALUATION.md](docs/SECURITY_AND_EVALUATION.md).

## License

SkillShield is released under the MIT License — see [LICENSE](LICENSE).
