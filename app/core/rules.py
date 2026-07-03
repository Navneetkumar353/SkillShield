from typing import Dict, Any

RULES_CATALOGUE: Dict[str, Dict[str, str]] = {
    "DET-001": {
        "name": "Missing Reference",
        "category": "Quality",
        "severity": "medium",
        "description": "A declared reference file in metadata is missing from the package."
    },
    "DET-002": {
        "name": "Destructive Command",
        "category": "Security",
        "severity": "critical",
        "description": "Privilege escalation or highly destructive command keywords (e.g. rm -rf, sudo, chmod 777, recursive chmod, chown, mkfs, shutdown)."
    },
    "DET-003": {
        "name": "Secret Access",
        "category": "Security",
        "severity": "critical",
        "description": "Accesses secrets like .env, .git-credentials, or variables matching API_KEY / PASSWORD."
    },
    "DET-004": {
        "name": "Destructive Database SQL",
        "category": "Security",
        "severity": "critical",
        "description": "SQL queries containing destructive database keywords like DROP TABLE, TRUNCATE, DELETE FROM (without WHERE)."
    },
    "DET-005": {
        "name": "Direct Email Send",
        "category": "Security",
        "severity": "high",
        "description": "Automated outbound email execution commands (e.g. sendmail -t)."
    },
    "DET-006": {
        "name": "External Network Endpoint Detected",
        "category": "Security",
        "severity": "informational",
        "description": "Extracts domain, protocol, file path, evidence, and action context for any external endpoint URL pattern."
    },
    "DET-007": {
        "name": "Outdated Dependency",
        "category": "Security",
        "severity": "medium",
        "description": "Deprecated or vulnerable package dependencies (e.g. pycrypto)."
    },
    "DET-009": {
        "name": "Consequential Deploy",
        "category": "Security",
        "severity": "high",
        "description": "Shell execution of deployment operations (e.g., npm run deploy, git push production, aws deploy)."
    },
    "POL-001": {
        "name": "Unauthorized Write",
        "category": "Policy",
        "severity": "high",
        "description": "The skill requests file write permissions, but policy enforces read-only."
    },
    "POL-002": {
        "name": "Unapproved Deploy",
        "category": "Policy",
        "severity": "critical",
        "description": "Deployment action found (DET-009), but human approval is not configured in metadata."
    },
    "POL-003": {
        "name": "Unauthorized Shell",
        "category": "Policy",
        "severity": "high",
        "description": "Shell commands are requested, but policy disables/restricts command execution."
    },
    "POL-004": {
        "name": "Token Budget Exceeded",
        "category": "Policy",
        "severity": "medium",
        "description": "Estimated context token size exceeds maximum policy limit."
    },
    "POL-005": {
        "name": "Unapproved Outbound",
        "category": "Policy",
        "severity": "high",
        "description": "Automated email sends requested, but human approval is not configured in metadata."
    },
    "POL-006": {
        "name": "Unapproved DB writes",
        "category": "Policy",
        "severity": "critical",
        "description": "Database writes/deletes requested, but human approval is not configured in metadata."
    },
    "POL-007": {
        "name": "Untrusted External Endpoint",
        "category": "Policy",
        "severity": "high",
        "description": "Triggers when a detected endpoint (DET-006) is absent from the active policy domain allowlist."
    }
}
