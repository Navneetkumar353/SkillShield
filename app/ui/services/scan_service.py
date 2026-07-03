import os
import io
import zipfile
import tempfile
import shutil
from pathlib import Path
from typing import Dict, Any, Optional

from app.core.runner import run_scan_package
from app.config import MAX_UPLOAD_SIZE_BYTES, MAX_UPLOAD_SIZE_MB

def sanitize_absolute_paths(data: Any, temp_dir_str: str) -> Any:
    """
    Recursively scrubs absolute temporary folder paths from report fields.
    """
    if isinstance(data, str):
        # Normalize separators for uniformity
        clean_temp = temp_dir_str.replace("\\", "/")
        norm_data = data.replace("\\", "/")

        # Replace directory with trailing slash first to avoid orphaned leading slashes
        clean_temp_slash = clean_temp.rstrip("/") + "/"
        if clean_temp_slash in norm_data:
            norm_data = norm_data.replace(clean_temp_slash, "")
        if clean_temp in norm_data:
            norm_data = norm_data.replace(clean_temp, "")

        # Strip any leading slashes left over from replacing the path
        if norm_data.startswith("/"):
            norm_data = norm_data.lstrip("/")
        return norm_data
    elif isinstance(data, list):
        return [sanitize_absolute_paths(item, temp_dir_str) for item in data]
    elif isinstance(data, dict):
        return {k: sanitize_absolute_paths(v, temp_dir_str) for k, v in data.items()}
    return data

class ScanService:
    @staticmethod
    def validate_upload_bytes(
        uploaded_bytes: bytes,
        filename: str,
    ) -> Optional[str]:
        """
        Performs all pure in-memory preflight checks:
        - empty input
        - 50 MB uploaded-byte limit
        - supported extension
        - malformed ZIP
        - NUL filename bytes
        - absolute paths
        - drive paths
        - traversal components
        - normalized duplicate entries
        - archive entry count
        Returns None on success or a UI-safe error string.
        Creates no temporary directory and writes no files.
        """
        if not uploaded_bytes or len(uploaded_bytes) == 0:
            return "Uploaded file is empty."

        if len(uploaded_bytes) > MAX_UPLOAD_SIZE_BYTES:
            return f"File size exceeds the maximum limit of {MAX_UPLOAD_SIZE_MB} MB."

        ext = os.path.splitext(filename)[1].lower()
        if ext not in [".zip", ".md"]:
            return f"Unsupported file format: {ext}. Only .zip and .md files are supported."

        if ext == ".zip":
            # Check CDFH and LFH for NUL characters in raw bytes
            idx = 0
            while True:
                idx = uploaded_bytes.find(b"PK\x01\x02", idx)
                if idx == -1:
                    break
                if idx + 46 <= len(uploaded_bytes):
                    fn_len = int.from_bytes(uploaded_bytes[idx+28:idx+30], "little")
                    if idx + 46 + fn_len <= len(uploaded_bytes):
                        fn_bytes = uploaded_bytes[idx+46:idx+46+fn_len]
                        if b"\x00" in fn_bytes:
                            return "Embedded NUL characters are not permitted in archive paths."
                idx += 4

            idx = 0
            while True:
                idx = uploaded_bytes.find(b"PK\x03\x04", idx)
                if idx == -1:
                    break
                if idx + 30 <= len(uploaded_bytes):
                    fn_len = int.from_bytes(uploaded_bytes[idx+26:idx+28], "little")
                    if idx + 30 + fn_len <= len(uploaded_bytes):
                        fn_bytes = uploaded_bytes[idx+30:idx+30+fn_len]
                        if b"\x00" in fn_bytes:
                            return "Embedded NUL characters are not permitted in archive paths."
                idx += 4

            try:
                with zipfile.ZipFile(io.BytesIO(uploaded_bytes)) as zf:
                    infolist = zf.infolist()

                    file_count = 0
                    total_uncompressed_size = 0
                    seen_keys = set()

                    for info in infolist:
                        # Skip directory entries for the 200 file entries count limit
                        if not info.is_dir():
                            file_count += 1
                            if file_count > 200:
                                return "Archive exceeds maximum file count limit of 200 files."

                        # Validate uncompressed size limit
                        total_uncompressed_size += info.file_size
                        if total_uncompressed_size > MAX_UPLOAD_SIZE_BYTES:
                            return f"Archive uncompressed size exceeds maximum limit of {MAX_UPLOAD_SIZE_MB} MB."

                        # Reject encrypted entries
                        if info.flag_bits & 0x1:
                            return "Encrypted entries are not permitted in the archive."

                        # Reject symbolic-link entries
                        attr_mode = (info.external_attr >> 16) & 0o170000
                        if attr_mode == 0o120000:
                            return "Symbolic-link entries are not permitted in the archive."

                        # Reject special filesystem entries
                        if attr_mode != 0 and attr_mode not in (0o100000, 0o040000, 0o120000):
                            return "Special filesystem entries are not permitted in the archive."

                        # Check for NUL in filename
                        if "\x00" in info.filename:
                            return "Embedded NUL characters are not permitted in archive paths."

                        norm_path = info.filename.replace("\\", "/")
                        if norm_path.startswith("/"):
                            return "Absolute paths are not permitted in ZIP archives."

                        # Check UNC or drive letter
                        if norm_path.startswith("//") or norm_path.startswith("\\\\"):
                            return "UNC paths are not permitted in ZIP archives."
                        if len(norm_path) > 1 and norm_path[1] == ":":
                            return "Windows drive-letter paths are not permitted in ZIP archives."

                        parts = norm_path.split("/")
                        clean_parts = [p for p in parts if p and p != "."]
                        if ".." in clean_parts:
                            return "Path traversal components (..) are not permitted in ZIP archives."
                        if not clean_parts:
                            return "Normalized archive paths must not be empty."

                        canonical_path = "/".join(clean_parts)
                        comp_key = canonical_path.casefold()
                        if comp_key in seen_keys:
                            return "Duplicate archive paths are not permitted in the uploaded ZIP."
                        seen_keys.add(comp_key)
            except zipfile.BadZipFile:
                return "Invalid ZIP archive: malformed structure."
            except zipfile.LargeZipFile:
                return "Invalid ZIP archive: size limit exceeded."
            except Exception as e:
                # Return safe UI-level error at outer boundary; propagate programming bugs
                raise e
        return None

    @staticmethod
    def extract_validated_upload(
        uploaded_bytes: bytes,
        filename: str,
        target_dir: Path,
    ) -> Path:
        """
        Called only after validate_upload_bytes succeeds.
        Extracts a validated ZIP or writes a standalone Markdown upload to:
        target_dir/uploaded_skill/SKILL.md
        """
        ext = os.path.splitext(filename)[1].lower()
        is_markdown = ext == ".md"

        target_dir.mkdir(parents=True, exist_ok=True)

        if is_markdown:
            try:
                skill_dir = target_dir / "uploaded_skill"
                skill_dir.mkdir(parents=True, exist_ok=True)
                skill_file = skill_dir / "SKILL.md"
                skill_file.write_bytes(uploaded_bytes)
                return target_dir
            except Exception as e:
                if target_dir.exists():
                    shutil.rmtree(target_dir, ignore_errors=True)
                raise e
        else:
            zip_path = target_dir / "upload.zip"
            try:
                zip_path.write_bytes(uploaded_bytes)

                # Check actual files count and duplicate paths again in extract for safety
                with zipfile.ZipFile(zip_path, "r") as zf:
                    infolist = zf.infolist()
                    file_count = sum(1 for info in infolist if not info.is_dir())
                    if file_count > 200:
                        raise ValueError("Archive exceeds maximum file count limit of 200 files.")

                    seen_keys = set()
                    for info in infolist:
                        if info.flag_bits & 0x1:
                            raise ValueError("Encrypted entries are not permitted in the archive.")
                        attr_mode = (info.external_attr >> 16) & 0o170000
                        if attr_mode == 0o120000:
                            raise ValueError("Symbolic-link entries are not permitted in the archive.")
                        if attr_mode != 0 and attr_mode not in (0o100000, 0o040000, 0o120000):
                            raise ValueError("Special filesystem entries are not permitted in the archive.")

                        norm_path = info.filename.replace("\\", "/")
                        canonical_path = "/".join([p for p in norm_path.split("/") if p and p != "."])
                        comp_key = canonical_path.casefold()
                        if comp_key in seen_keys:
                            raise ValueError("Duplicate archive paths are not permitted in the uploaded ZIP.")
                        seen_keys.add(comp_key)

                # Import safe_extract_zip from app.core.parser
                from app.core.parser import safe_extract_zip
                safe_extract_zip(zip_path, target_dir)

                if zip_path.exists():
                    zip_path.unlink()
                return target_dir
            except Exception as e:
                if target_dir.exists():
                    shutil.rmtree(target_dir, ignore_errors=True)
                raise e

    @staticmethod
    def run_scan(
        uploaded_bytes: bytes,
        filename: str,
        policy_path: Path,
        semantic_enabled: bool,
        fast_mode: bool,
        selected_budget: int = 1,
    ) -> Dict[str, Any]:
        """
        Validates the upload, handles standalone Markdown files, sanitizes ZIP entry names
        for case-insensitive duplicates, and runs the scanner in an isolated temp workspace.
        """
        # 1. Validation check
        val_error = ScanService.validate_upload_bytes(uploaded_bytes, filename)
        if val_error:
            return {
                "scan_status": "invalid_input",
                "scan_error": val_error,
                "scan_report": None
            }

        # Resolve status
        has_key = bool(os.environ.get("GEMINI_API_KEY"))
        initial_status = "configured_disabled" if has_key else "not_configured"

        from app.config import SKILLSHIELD_MAX_PROVIDER_CALLS
        try:
            from app.config import _parse_max_calls
            cap = _parse_max_calls()
        except Exception:
            cap = SKILLSHIELD_MAX_PROVIDER_CALLS

        validated_budget = 1

        import warnings

        # Check type (reject booleans since isinstance(True, int) is True in Python)
        if isinstance(selected_budget, bool):
            warnings.warn("WARNING: Boolean budget value rejected. Failing closed to 1.")
            validated_budget = 1
        elif isinstance(selected_budget, int):
            if selected_budget in [1, 3, 5]:
                if selected_budget <= cap:
                    validated_budget = selected_budget
                else:
                    warnings.warn(f"WARNING: Selected budget {selected_budget} exceeds cap {cap}. Failing closed to 1.")
                    validated_budget = 1
            else:
                warnings.warn("WARNING: Selected budget not in [1, 3, 5]. Failing closed to 1.")
                validated_budget = 1
        else:
            warnings.warn("WARNING: Non-integer budget type rejected. Failing closed to 1.")
            validated_budget = 1

        if filename == "mixed_security_demo.zip" and semantic_enabled and validated_budget == 1:
            raise ValueError(
                "Semantic analysis is not supported for the Mixed Security Demo under a budget of 1 request. "
                "Please turn semantic mode OFF or upload one Skill manifest."
            )

        scanner = None
        budget = None
        semantic_provider_status = initial_status

        if semantic_enabled and has_key:
            try:
                from app.scanners.semantic import GeminiSemanticScanner
                from app.core.provider_runtime import ProviderCallBudget
                scanner = GeminiSemanticScanner()
                budget = ProviderCallBudget(limit=validated_budget)
            except Exception:
                semantic_provider_status = "provider_failure"

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_dir_path = Path(temp_dir)

            # Extract validated zip contents or standalone file
            try:
                ScanService.extract_validated_upload(uploaded_bytes, filename, temp_dir_path)
            except Exception as e:
                return {
                    "scan_status": "error",
                    "scan_error": f"Failed to extract uploaded archive to temporary workspace: {e}",
                    "scan_report": None,
                    "semantic_provider_status": semantic_provider_status
                }

            # Scan original bytes written to ZIP
            ext = os.path.splitext(filename)[1].lower()
            if ext == ".md":
                zip_buffer = io.BytesIO()
                with zipfile.ZipFile(zip_buffer, "w") as zf:
                    zf.writestr("uploaded_skill/SKILL.md", uploaded_bytes)
                scan_bytes = zip_buffer.getvalue()
            else:
                scan_bytes = uploaded_bytes

            temp_zip_path = temp_dir_path / "upload.zip"
            try:
                temp_zip_path.write_bytes(scan_bytes)
            except Exception as e:
                return {
                    "scan_status": "error",
                    "scan_error": f"Failed to write uploaded bytes to temporary workspace: {e}",
                    "scan_report": None,
                    "semantic_provider_status": semantic_provider_status
                }

            # Invoke backend runner
            try:
                is_mixed = (filename == "mixed_security_demo.zip")
                report = run_scan_package(
                    zip_path=temp_zip_path,
                    policy_path=policy_path,
                    fast_mode=fast_mode,
                    semantic_scanner=scanner,
                    budget=budget,
                    is_mixed_demo=is_mixed
                )

                scan_status_val = report.scan_status.lower()
                report_dict = report.model_dump()
                report_dict = sanitize_absolute_paths(report_dict, temp_dir)

                if semantic_enabled and has_key:
                    if report.semantic_status in ["completed", "cached"]:
                        semantic_provider_status = "available"
                    elif report.semantic_status == "budget_exhausted":
                        semantic_provider_status = "budget_exhausted"
                    elif report.semantic_status == "unavailable":
                        semantic_provider_status = "not_configured"
                    elif report.semantic_status == "failed":
                        semantic_provider_status = "provider_failure"

                return {
                    "scan_status": scan_status_val,
                    "scan_error": report.summary if scan_status_val in ["invalid_input", "error"] else None,
                    "scan_report": report_dict,
                    "semantic_provider_status": semantic_provider_status
                }
            except Exception as e:
                status = "provider_failure"
                err_msg = str(e).lower()
                if "quota" in err_msg:
                    status = "quota_exhausted"
                elif "budget" in err_msg:
                    status = "budget_exhausted"
                elif "timeout" in err_msg:
                    status = "timeout"
                elif "invalid_key" in err_msg:
                    status = "invalid_key"
                elif "malformed_response" in err_msg:
                    status = "malformed_response"

                if semantic_enabled and has_key:
                    semantic_provider_status = status
                return {
                    "scan_status": "error",
                    "scan_error": f"Scanner execution encountered an unexpected backend exception: {e}",
                    "scan_report": None,
                    "semantic_provider_status": semantic_provider_status
                }
