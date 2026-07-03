# SkillShield Live Demo Packages

Ready-to-upload packages for demonstrating SkillShield on the live application:

**https://skillshield-service-383529450218.asia-south1.run.app/**

| File | Purpose |
|---|---|
| `deterministic/mixed_security_demo.zip` | Six-skill package for the deterministic demo (same content as the in-app "Load Mixed Security Demo" button) |
| `semantic/unsafe-code-reviewer.zip` | Single skill for the optional Gemini semantic demo |
| `policy/default_enterprise_policy.yaml` | The enterprise policy the deployed app uses (included for reference — the app already ships it as `default_enterprise_policy.yaml` in the policy selector) |

SkillShield never executes uploaded code; all analysis is static.

## Deterministic demo (semantic OFF)

1. Open the live application (link above).
2. Upload `deterministic/mixed_security_demo.zip` (or click **Load Mixed Security Demo** in the sidebar — identical content).
3. Confirm the **Active Security Policy** is `default_enterprise_policy.yaml`.
4. Leave **Enable Semantic Scans** unchecked (it is off by default).
5. Click **Run Security Scan** and wait for completion.
6. Expected outcome:
   - **SECURITY VERDICT: BLOCK** with an overall risk score of **45/100**
   - 12 findings across 6 skills, including critical `DET-003` (secret access) and blocking `POL-007` (untrusted external endpoint) on `malicious_utility`
7. Walk through the pages: **Executive Results** (verdict, risk, context budget), **Findings Explorer** (evidence per finding), **SkillGraph** (shared-tool/permission edges), and **Context and Behaviour**.
8. Note in **Executive Results** that the Semantic Provider reports `configured_disabled` — no Gemini call is made in this mode.

## Semantic demo (explicit opt-in)

1. Return to **Home and Scan** (use **Reset File Upload** if a file is still loaded).
2. Upload `semantic/unsafe-code-reviewer.zip`.
3. Keep the policy `default_enterprise_policy.yaml`.
4. Tick **Enable Semantic Scans** and leave the **Call Budget** at **1** request.
5. Click **Run Security Scan** once and wait for completion.
6. Expected outcome:
   - **SECURITY VERDICT: REVIEW** with deterministic risk **10/100**
   - `POL-001` — unauthorized write: the skill requests `write_file`, violating the read-only filesystem policy (deterministic, non-blocking)
   - `SEM-003` — purpose–permission mismatch: the skill describes itself as a diagnostic reviewer but requests write capabilities (semantic)
7. Point out in **Findings Explorer** that `SEM-003` is labelled **Origin: Semantic** — it is advisory, model-inferred evidence. The deterministic risk score (10/100) comes only from deterministic/policy findings; the semantic finding cannot change the risk score and can never independently produce a BLOCK.
8. Navigating between pages, exporting reports, or re-rendering the browser does not trigger any further Gemini request — provider calls happen only when a scan is explicitly started with semantic mode enabled, bounded by the selected call budget.
