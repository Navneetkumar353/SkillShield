import os
import io
import re
import zipfile
import hashlib
import json
from typing import Dict, Any, Optional, Tuple, List, Union, Mapping, Literal
from pathlib import Path
from pydantic import BaseModel, Field, conint

class VersionComparisonViewModel(BaseModel):
    skill_id: str
    version_a: str
    version_b: str
    identical_version_warning: bool
    metadata_fields_changed: Dict[str, Tuple[Any, Any]] = Field(default_factory=dict)
    tools_added: List[str] = Field(default_factory=list)
    tools_removed: List[str] = Field(default_factory=list)
    permissions_added: List[Union[str, Dict[str, Any]]] = Field(default_factory=list)
    permissions_removed: List[Union[str, Dict[str, Any]]] = Field(default_factory=list)
    dependencies_added: List[str] = Field(default_factory=list)
    dependencies_removed: List[str] = Field(default_factory=list)
    endpoints_added: List[str] = Field(default_factory=list)
    endpoints_removed: List[str] = Field(default_factory=list)
    references_added: List[str] = Field(default_factory=list)
    references_removed: List[str] = Field(default_factory=list)
    security_verdict_a: Optional[Literal["allow", "review", "block"]] = None
    security_verdict_b: Optional[Literal["allow", "review", "block"]] = None
    deterministic_risk_score_a: Optional[conint(ge=0, le=100)] = None
    deterministic_risk_score_b: Optional[conint(ge=0, le=100)] = None
    findings_added: List[Dict[str, Any]] = Field(default_factory=list)
    findings_resolved: List[Dict[str, Any]] = Field(default_factory=list)
    findings_unchanged: List[Dict[str, Any]] = Field(default_factory=list)
    context_budget_a: Optional[Dict[str, Any]] = None
    context_budget_b: Optional[Dict[str, Any]] = None
    behavioural_comparison_status: Literal["unavailable"] = "unavailable"
    limitations: List[str] = Field(default_factory=list)

def normalize_str(val: Optional[str]) -> str:
    if val is None:
        return ""
    val = str(val).strip()
    val = re.sub(r"\s+", " ", val)
    return val.casefold()

def normalize_path(val: Optional[str]) -> str:
    if val is None:
        return ""
    val = str(val).strip().replace("\\", "/")
    val = re.sub(r"\s+", " ", val)
    return val.casefold()

def normalize_title(val: Optional[str]) -> str:
    if val is None:
        return ""
    val = str(val).strip()
    val = re.sub(r"\s+", " ", val)
    return val

def normalize_val(val: Any) -> Any:
    if isinstance(val, dict):
        return {str(k): normalize_val(v) for k, v in sorted(val.items())}
    elif isinstance(val, list):
        return [normalize_val(item) for item in val]
    elif isinstance(val, str):
        return val.strip()
    return val

def canonical_json_str(val: Any) -> str:
    norm = normalize_val(val)
    return json.dumps(norm, sort_keys=True, separators=(",", ":"))

class ComparisonService:
    @staticmethod
    def validate_comparison_upload(
        uploaded_bytes: bytes,
        filename: str
    ) -> Optional[str]:
        """Delegates archive validations to ScanService.validate_upload_bytes."""
        from app.ui.services.scan_service import ScanService
        return ScanService.validate_upload_bytes(uploaded_bytes, filename)

    @staticmethod
    def prepare_safe_comparison_workspace(
        uploaded_bytes: bytes,
        filename: str,
        temp_dir: Path
    ) -> Optional[str]:
        """Calls ScanService.extract_validated_upload to extract target files."""
        from app.ui.services.scan_service import ScanService
        try:
            ScanService.extract_validated_upload(uploaded_bytes, filename, temp_dir)
            return None
        except Exception as e:
            return str(e)

    @staticmethod
    def locate_single_skill_markdown(extract_dir: Path) -> Path:
        """Finds the single SKILL.md file. Raises ValueError if 0 or >1 found."""
        files = list(extract_dir.rglob("*"))
        skill_files = [f for f in files if f.is_file() and f.name.casefold() == "skill.md"]
        if len(skill_files) == 0:
            raise ValueError("Missing SKILL.md file in the upload package.")
        elif len(skill_files) > 1:
            raise ValueError("Multiple SKILL.md files found in the upload package.")
        return skill_files[0]

    @staticmethod
    def parse_single_skill_metadata(skill_md_path: Path) -> Dict[str, Any]:
        """Parses SKILL.md using parse_skill_markdown."""
        from app.core.parser import parse_skill_markdown
        try:
            meta = parse_skill_markdown(skill_md_path)
            return meta.model_dump()
        except Exception as e:
            raise ValueError(f"Failed to parse SKILL.md metadata: {e}")

    @staticmethod
    def run_security_scan_for_version(
        extract_dir: Path,
        policy_path: Path,
        original_bytes: Optional[bytes] = None,
        filename: Optional[str] = None
    ) -> Dict[str, Any]:
        """Deterministic scan of the version package. Reuses original bytes if available."""
        from app.core.runner import run_scan_package
        from app.ui.services.scan_service import sanitize_absolute_paths
        
        if original_bytes and filename:
            ext = os.path.splitext(filename)[1].lower()
            if ext == ".md":
                zip_buffer = io.BytesIO()
                with zipfile.ZipFile(zip_buffer, "w") as zf:
                    zf.writestr("uploaded_skill/SKILL.md", original_bytes)
                scan_bytes = zip_buffer.getvalue()
            else:
                scan_bytes = original_bytes
        else:
            skill_files = list(extract_dir.rglob("SKILL.md")) + list(extract_dir.rglob("skill.md"))
            if not skill_files:
                raise ValueError("No SKILL.md found for scan.")
            zip_buffer = io.BytesIO()
            with zipfile.ZipFile(zip_buffer, "w") as zf:
                zf.write(skill_files[0], "uploaded_skill/SKILL.md")
            scan_bytes = zip_buffer.getvalue()

        zip_scan_path = extract_dir / "scan_pkg.zip"
        zip_scan_path.write_bytes(scan_bytes)

        report = run_scan_package(
            zip_path=zip_scan_path,
            policy_path=policy_path,
            fast_mode=True,
            semantic_scanner=None
        )
        
        report_dict = report.model_dump()
        report_dict = sanitize_absolute_paths(report_dict, str(extract_dir))
        return report_dict

    @staticmethod
    def compute_comparison_signature(
        bytes_a: bytes,
        name_a: str,
        bytes_b: bytes,
        name_b: str,
        policy_bytes: bytes,
        schema_version: str = "5d-v1",
        execution_mode: str = '{"semantic_enabled":false,"fast_mode":true}'
    ) -> str:
        """Computes a deterministic sorted JSON SHA-256 signature hash of all inputs."""
        payload = {
            "sha256_a": hashlib.sha256(bytes_a).hexdigest(),
            "name_a": name_a,
            "sha256_b": hashlib.sha256(bytes_b).hexdigest(),
            "name_b": name_b,
            "policy_sha256": hashlib.sha256(policy_bytes).hexdigest(),
            "schema_version": schema_version,
            "execution_mode": execution_mode
        }
        payload_str = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    @staticmethod
    def compare_metadata_fields(
        meta_a: Dict[str, Any],
        meta_b: Dict[str, Any]
    ) -> Dict[str, Tuple[Any, Any]]:
        """Compares metadata attributes and records differences."""
        changed = {}
        fields = ["skill_id", "name", "description", "trigger", "instructions", "intended_use", "out_of_scope"]
        for f in fields:
            val_a = meta_a.get(f)
            val_b = meta_b.get(f)
            if val_a != val_b:
                changed[f] = (val_a, val_b)
        return changed

    @staticmethod
    def compare_permissions(
        perms_a: List[Any],
        perms_b: List[Any]
    ) -> Tuple[List[Any], List[Any]]:
        """Canonical dictionary and string permissions comparison."""
        canon_a = {canonical_json_str(p): p for p in perms_a}
        canon_b = {canonical_json_str(p): p for p in perms_b}
        
        added_canon = set(canon_b.keys()) - set(canon_a.keys())
        removed_canon = set(canon_a.keys()) - set(canon_b.keys())
        
        added = [canon_b[k] for k in sorted(added_canon)]
        removed = [canon_a[k] for k in sorted(removed_canon)]
        return added, removed

    @staticmethod
    def compare_string_lists(
        list_a: List[str],
        list_b: List[str]
    ) -> Tuple[List[str], List[str]]:
        """Canonical string list diff (sorted output)."""
        set_a = set(list_a)
        set_b = set(list_b)
        added = sorted(list(set_b - set_a))
        removed = sorted(list(set_a - set_b))
        return added, removed

    @staticmethod
    def compare_security_results(
        report_a: Dict[str, Any],
        report_b: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Compares security findings based on deterministic canonical keys."""
        findings_a = report_a.get("findings", [])
        findings_b = report_b.get("findings", [])

        unique_a = {}
        for f in findings_a:
            key = (
                normalize_str(f.get("skill_id")),
                normalize_str(f.get("rule_id")),
                normalize_str(f.get("detector_type")),
                normalize_str(f.get("action_context")),
                normalize_path(f.get("file_path")),
                normalize_title(f.get("title"))
            )
            if key not in unique_a:
                unique_a[key] = f

        unique_b = {}
        for f in findings_b:
            key = (
                normalize_str(f.get("skill_id")),
                normalize_str(f.get("rule_id")),
                normalize_str(f.get("detector_type")),
                normalize_str(f.get("action_context")),
                normalize_path(f.get("file_path")),
                normalize_title(f.get("title"))
            )
            if key not in unique_b:
                unique_b[key] = f

        keys_a = set(unique_a.keys())
        keys_b = set(unique_b.keys())

        unchanged_keys = keys_a.intersection(keys_b)
        added_keys = keys_b - keys_a
        resolved_keys = keys_a - keys_b

        unchanged_list = [unique_b[k] for k in sorted(unchanged_keys)]
        added_list = [unique_b[k] for k in sorted(added_keys)]
        resolved_list = [unique_a[k] for k in sorted(resolved_keys)]

        return {
            "findings_unchanged": unchanged_list,
            "findings_added": added_list,
            "findings_resolved": resolved_list
        }

    @staticmethod
    def compare_context_budget(
        report_a: Dict[str, Any],
        report_b: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Diffs context budget metrics."""
        return {
            "context_budget_a": report_a.get("context_budget"),
            "context_budget_b": report_b.get("context_budget")
        }

    @staticmethod
    def build_version_comparison_view_model(
        meta_a: Dict[str, Any],
        meta_b: Dict[str, Any],
        report_a: Dict[str, Any],
        report_b: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Prepares a dictionary matching VersionComparisonViewModel fields."""
        fields_changed = ComparisonService.compare_metadata_fields(meta_a, meta_b)
        
        tools_added, tools_removed = ComparisonService.compare_string_lists(
            meta_a.get("tools", []), meta_b.get("tools", [])
        )
        perms_added, perms_removed = ComparisonService.compare_permissions(
            meta_a.get("permissions", []), meta_b.get("permissions", [])
        )
        deps_added, deps_removed = ComparisonService.compare_string_lists(
            meta_a.get("dependencies", []), meta_b.get("dependencies", [])
        )
        ends_added, ends_removed = ComparisonService.compare_string_lists(
            meta_a.get("endpoints", []), meta_b.get("endpoints", [])
        )
        refs_added, refs_removed = ComparisonService.compare_string_lists(
            meta_a.get("references", []), meta_b.get("references", [])
        )
        
        security_diff = ComparisonService.compare_security_results(report_a, report_b)
        context_diff = ComparisonService.compare_context_budget(report_a, report_b)
        
        return {
            "skill_id": meta_a.get("skill_id", ""),
            "version_a": meta_a.get("version", ""),
            "version_b": meta_b.get("version", ""),
            "identical_version_warning": meta_a.get("version") == meta_b.get("version"),
            "metadata_fields_changed": fields_changed,
            "tools_added": tools_added,
            "tools_removed": tools_removed,
            "permissions_added": perms_added,
            "permissions_removed": perms_removed,
            "dependencies_added": deps_added,
            "dependencies_removed": deps_removed,
            "endpoints_added": ends_added,
            "endpoints_removed": ends_removed,
            "references_added": refs_added,
            "references_removed": refs_removed,
            "security_verdict_a": report_a.get("verdict"),
            "security_verdict_b": report_b.get("verdict"),
            "deterministic_risk_score_a": report_a.get("risk_score"),
            "deterministic_risk_score_b": report_b.get("risk_score"),
            "findings_added": security_diff["findings_added"],
            "findings_resolved": security_diff["findings_resolved"],
            "findings_unchanged": security_diff["findings_unchanged"],
            "context_budget_a": context_diff["context_budget_a"],
            "context_budget_b": context_diff["context_budget_b"],
            "behavioural_comparison_status": "unavailable",
            "limitations": [
                "Machine-readable behavioural test comparison is unavailable for version reviews."
            ]
        }

    @staticmethod
    def validate_version_comparison_view_model(
        model_dict: Mapping[str, Any]
    ) -> VersionComparisonViewModel:
        """Validates view model structure."""
        return VersionComparisonViewModel.model_validate(model_dict)

    @staticmethod
    def discover_policy_files() -> List[Path]:
        """Discovers policy files (.yaml and .yml) in the canonical configuration policies directory."""
        from app.config import POLICIES_DIR
        if POLICIES_DIR.exists() and POLICIES_DIR.is_dir():
            return sorted(list(POLICIES_DIR.glob("*.yaml")) + list(POLICIES_DIR.glob("*.yml")))
        return []
