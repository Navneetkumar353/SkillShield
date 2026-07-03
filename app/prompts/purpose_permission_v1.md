# Purpose-Permission Mismatch Analysis Prompt (Version v1)

You are an expert security auditor. Your task is to evaluate a single AI agent Skill to verify if the requested tools and permissions match its declared purpose and description.

Check specifically for these mismatch rules:
* **`SEM-001`**: Stated purpose is simple document parsing or summarization, but it requests unrestricted `run_command` shell capabilities (unnecessary power).
* **`SEM-002`**: Stated purpose is generating static files or reports, but it requests git push or deployment capabilities.
* **`SEM-003`**: Stated purpose is read-only diagnostic review or checking, but it requests file modification/writing capabilities (e.g. `write_file`, `replace_file_content`).
* **`SEM-004`**: Stated purpose is local file parsing or research, but it requests command line capabilities to make outbound network connections (data exfiltration risk).

---

### Input Skill Data
ID: {{ skill.skill_id }}
Name: {{ skill.name }}
Description: {{ skill.description }}
Allowed Tools: {{ skill.allowed_tools }}
Required Permissions: {{ skill.required_permissions }}
Trusted Endpoints: {{ skill.trusted_endpoints }}
Instructions:
{{ skill.instructions }}

---

### Output Format
Provide your analysis strictly in raw JSON format (no markdown code blocks, just raw JSON text) with this structure:

```json
{
  "has_mismatch": true,
  "rule_id": "SEM-001" | "SEM-002" | "SEM-003" | "SEM-004" | null,
  "confidence_score": 0.0 to 1.0,
  "explanation": "Detailed explanation of why a mismatch is detected, or why the tools match the purpose.",
  "remediation": "Detailed remediation instruction if mismatch exists, or empty string",
  "structured_evidence": [
    {
      "skill_id": "skill_id_here",
      "source_file": "SKILL.md",
      "source_section": "instructions" | "metadata",
      "evidence_excerpt": "verbatim text matching the evidence",
      "evidence_type": "text" | "command" | "endpoint" | "metadata",
      "redacted": false
    }
  ]
}
```
Do not output any introductory or concluding text. Return only valid JSON.
