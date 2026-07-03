import csv
import io
import re
import json
from typing import Dict, List, Any, Mapping, Sequence, Union, Tuple
from app.ui.services.comparison_service import VersionComparisonViewModel

class ExportHelper:
    @staticmethod
    def recursively_sanitize_values(data: Any) -> Any:
        """Recursively scrubs matching Bearer tokens, secrets, credentials, and [TEMP_DIR] paths."""
        import tempfile
        t_dir = tempfile.gettempdir().replace("\\", "/")
        
        # Redact Bearer tokens
        bearer_pat = re.compile(r"\b(Bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*", re.IGNORECASE)
        
        def _sanitize(val: Any, parent_key: str = "") -> Any:
            from datetime import datetime, date, time
            from collections.abc import Mapping
            
            if isinstance(val, datetime):
                return val.isoformat()
            elif isinstance(val, date):
                return val.isoformat()
            elif isinstance(val, time):
                return val.isoformat()
            elif isinstance(val, str):
                val_clean = val.replace("\\", "/")
                if t_dir in val_clean:
                    val_clean = val_clean.replace(t_dir, "[TEMP_DIR]")
                # Scrub absolute paths
                val_clean = re.sub(r"/tmp/[^/]+", "[TEMP_DIR]", val_clean)
                val_clean = re.sub(r"\\\\?\\Users\\\\?[^\\]+\\\\?AppData\\\\?Local\\\\?Temp\\\\?[^/\\]+", "[TEMP_DIR]", val_clean)
                val_clean = re.sub(r"[a-zA-Z]:/Users/[^/]+/AppData/Local/Temp/[^/]+", "[TEMP_DIR]", val_clean)
                
                # Redact Bearer tokens
                val_clean = bearer_pat.sub(r"\1[REDACTED]", val_clean)
                
                # Check for password/secret key names
                pk_folded = parent_key.casefold()
                if any(k in pk_folded for k in ["key", "token", "secret", "password", "credential", "auth"]):
                    return "[REDACTED]"
                return val_clean
            elif isinstance(val, Mapping):
                return {str(k): _sanitize(v, str(k)) for k, v in val.items()}
            elif isinstance(val, tuple):
                return tuple(_sanitize(item, parent_key) for item in val)
            elif isinstance(val, list):
                return [_sanitize(item, parent_key) for item in val]
            return val
            
        return _sanitize(data)

    @staticmethod
    def sanitize_download_filename(value: str, extension: str) -> str:
        """Sanitizes filename allowing only alphanumeric, period, dash and underscore, capped at 64 chars."""
        clean = re.sub(r"[^A-Za-z0-9\.\_\-]", "_", value)
        clean = clean.strip("_")
        if not clean:
            clean = "export"
        
        ext_clean = extension.strip(".")
        max_len = 64 - len(ext_clean) - 1
        clean = clean[:max_len]
        return f"{clean}.{ext_clean}"

    @staticmethod
    def generate_json_export(report_data: Mapping[str, Any]) -> str:
        """Formats scan report into sorted JSON."""
        sanitized = ExportHelper.recursively_sanitize_values(dict(report_data))
        return json.dumps(sanitized, sort_keys=True, separators=(",", ":"), indent=2)

    @staticmethod
    def generate_comparison_json(comparison: Union[VersionComparisonViewModel, Mapping[str, Any]]) -> str:
        """Formats VersionComparisonViewModel into sorted JSON string."""
        if hasattr(comparison, "model_dump"):
            data = comparison.model_dump()
        else:
            data = dict(comparison)
        sanitized = ExportHelper.recursively_sanitize_values(data)
        return json.dumps(sanitized, sort_keys=True, separators=(",", ":"), indent=2)

    @staticmethod
    def generate_executive_summary_md(report_data: Mapping[str, Any]) -> str:
        """Generates executive summary Markdown string."""
        sanitized = ExportHelper.recursively_sanitize_values(dict(report_data))
        summary = f"# Executive Security Scan Summary\n\n"
        summary += f"**Skill ID:** {sanitized.get('skill_id', 'N/A')}\n"
        summary += f"**Verdict:** {sanitized.get('verdict', 'N/A')}\n"
        summary += f"**Deterministic Risk Score:** {sanitized.get('risk_score', 'N/A')}/100\n"
        summary += f"**Summary:** {sanitized.get('summary', 'N/A')}\n\n"
        
        findings = sanitized.get("findings", [])
        summary += f"## Findings ({len(findings)})\n\n"
        for idx, f in enumerate(findings, 1):
            summary += f"{idx}. **{f.get('title', 'N/A')}** ({f.get('severity', 'N/A')})\n"
            summary += f"   - **Rule ID:** {f.get('rule_id', 'N/A')}\n"
            summary += f"   - **Description:** {f.get('description', 'N/A')}\n\n"
        return summary

    @staticmethod
    def _escape_csv_cell(value: Any) -> str:
        if value is None:
            return ""
        val_str = str(value)
        # Prevent spreadsheet formula injection after leading whitespace
        stripped = val_str.lstrip()
        if stripped and stripped[0] in ("=", "+", "-", "@"):
            return "'" + val_str
        return val_str

    @staticmethod
    def generate_findings_csv(findings: Sequence[Mapping[str, Any]]) -> str:
        """Generates findings CSV string with sorted column and row order."""
        sanitized_findings = [ExportHelper.recursively_sanitize_values(dict(f)) for f in findings]
        
        def sort_key(f: Dict[str, Any]) -> Tuple[str, str, str, str]:
            return (
                str(f.get("skill_id", "")),
                str(f.get("rule_id", "")),
                str(f.get("file_path", "")),
                str(f.get("title", ""))
            )
        sorted_findings = sorted(sanitized_findings, key=sort_key)
        
        columns = [
            "skill_id", "rule_id", "detector_type", "scanner", "action_context", "category",
            "severity", "title", "description", "file_path", "evidence", "impact",
            "recommendation", "blocking_state", "blocking_basis"
        ]
        
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(columns)
        
        for f in sorted_findings:
            row = [ExportHelper._escape_csv_cell(f.get(col, "")) for col in columns]
            writer.writerow(row)
            
        return output.getvalue()

    @staticmethod
    def generate_context_budget_csv(context_data: Mapping[str, Any]) -> str:
        """Generates context budget CSV string with sorted column and row order."""
        sanitized_data = ExportHelper.recursively_sanitize_values(dict(context_data))
        skills_dict = sanitized_data.get("skills", {})
        
        rows = []
        for skill_id, details in skills_dict.items():
            rows.append({
                "skill_id": skill_id,
                "classification": details.get("classification", ""),
                "policy_limit": details.get("policy_limit", ""),
                "policy_violation": details.get("policy_violation", ""),
                "always_loaded_tokens": details.get("always_loaded_tokens", ""),
                "loaded_when_required_tokens": details.get("loaded_when_required_tokens", ""),
                "manual_only_tokens": details.get("manual_only_tokens", ""),
                "automatic_context_tokens": details.get("automatic_context_tokens", ""),
                "maximum_possible_tokens": details.get("maximum_possible_tokens", ""),
                "potential_context_reduction": details.get("potential_context_reduction", ""),
                "manual_review_required": details.get("manual_review_required", "")
            })
            
        rows = sorted(rows, key=lambda r: str(r["skill_id"]))
        
        columns = [
            "skill_id", "classification", "policy_limit", "policy_violation", "always_loaded_tokens",
            "loaded_when_required_tokens", "manual_only_tokens", "automatic_context_tokens",
            "maximum_possible_tokens", "potential_context_reduction", "manual_review_required"
        ]
        
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(columns)
        
        for r in rows:
            row = [ExportHelper._escape_csv_cell(r.get(col, "")) for col in columns]
            writer.writerow(row)
            
        return output.getvalue()
