import os
import streamlit as st
from pathlib import Path
import tempfile
from app.ui.services.comparison_service import ComparisonService
from app.ui.components.exports import ExportHelper

# Page config
st.set_page_config(page_title="Compare Versions", page_icon="⚖️", layout="wide")

# Initialize session state keys using setdefault
st.session_state.setdefault("comparison_status", "idle")
st.session_state.setdefault("comparison_error", None)
st.session_state.setdefault("comparison_result", None)
st.session_state.setdefault("comparison_sig", "")

st.title("⚖️ Version Comparison & Review")
st.write("Compare two versions of a skill to view metadata updates, permission changes, security verdict shifts, and context budget differences.")

# Sidebar policy file selection
policy_files = ComparisonService.discover_policy_files()
policy_options = {f.name: f for f in policy_files}

if not policy_files:
    # Clear stale comparison cache
    st.session_state.comparison_status = "idle"
    st.session_state.comparison_error = None
    st.session_state.comparison_result = None
    st.session_state.comparison_sig = ""
    
    from app.config import BASE_DIR, POLICIES_DIR
    try:
        display_path = str(POLICIES_DIR.relative_to(BASE_DIR)).replace("\\", "/")
    except Exception:
        display_path = str(POLICIES_DIR).replace("\\", "/")
    st.warning(f"⚠️ No policy configuration files discovered under `{display_path}`. Version comparison cannot proceed.")
    st.stop()

selected_policy_name = st.sidebar.selectbox("Select Security Policy", list(policy_options.keys()))
st.sidebar.caption("Policy applies equally to both version scans.")
selected_policy_path = policy_options[selected_policy_name]
policy_bytes = selected_policy_path.read_bytes()

# File uploaders
st.caption("Upload two packages with the same skill_id as ZIP or MD files.")
col_upload_a, col_upload_b = st.columns(2)
with col_upload_a:
    upload_a = st.file_uploader("Upload Version A (ZIP or MD)", type=["zip", "md"], key="uploader_version_a")
with col_upload_b:
    upload_b = st.file_uploader("Upload Version B (ZIP or MD)", type=["zip", "md"], key="uploader_version_b")

# If files are uploaded, compute comparison signature
if upload_a and upload_b:
    bytes_a = upload_a.getvalue()
    bytes_b = upload_b.getvalue()
    name_a = upload_a.name
    name_b = upload_b.name
    
    new_sig = ComparisonService.compute_comparison_signature(
        bytes_a=bytes_a,
        name_a=name_a,
        bytes_b=bytes_b,
        name_b=name_b,
        policy_bytes=policy_bytes
    )
    
    # Invalidate cached results on input mismatch
    if st.session_state.comparison_sig != new_sig:
        st.session_state.comparison_status = "idle"
        st.session_state.comparison_error = None
        st.session_state.comparison_result = None
        st.session_state.comparison_sig = new_sig

# Comparison action
if upload_a and upload_b:
    if st.session_state.comparison_status == "idle":
        if st.button("Compare Skill Versions", type="primary"):
            st.session_state.comparison_status = "validating"
            st.rerun()

# Run validations and scans
if st.session_state.comparison_status == "validating":
    # Sequential in-memory validation checks
    val_err_a = ComparisonService.validate_comparison_upload(bytes_a, name_a)
    val_err_b = ComparisonService.validate_comparison_upload(bytes_b, name_b)
    
    if val_err_a or val_err_b:
        st.session_state.comparison_status = "invalid_input"
        st.session_state.comparison_error = f"Version A: {val_err_a}" if val_err_a else f"Version B: {val_err_b}"
        st.rerun()
    else:
        st.session_state.comparison_status = "scanning"
        st.rerun()

if st.session_state.comparison_status == "scanning":
    # Isolated filesystem workspace creation
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_dir_path = Path(temp_dir)
        subdir_a = temp_dir_path / "version_a"
        subdir_b = temp_dir_path / "version_b"
        
        err_a = ComparisonService.prepare_safe_comparison_workspace(bytes_a, name_a, subdir_a)
        err_b = ComparisonService.prepare_safe_comparison_workspace(bytes_b, name_b, subdir_b)
        
        if err_a or err_b:
            st.session_state.comparison_status = "error"
            st.session_state.comparison_error = f"Extraction failed: {err_a or err_b}"
            st.rerun()
            
        try:
            # Locate SKILL.md case-insensitively
            md_a = ComparisonService.locate_single_skill_markdown(subdir_a)
            md_b = ComparisonService.locate_single_skill_markdown(subdir_b)
            
            # Parse metadata
            meta_a = ComparisonService.parse_single_skill_metadata(md_a)
            meta_b = ComparisonService.parse_single_skill_metadata(md_b)
            
            # Check inputs invariants
            skill_id_a = meta_a.get("skill_id")
            skill_id_b = meta_b.get("skill_id")
            version_a = meta_a.get("version")
            version_b = meta_b.get("version")
            
            if not skill_id_a or not skill_id_b:
                st.session_state.comparison_status = "invalid_input"
                st.session_state.comparison_error = "Missing skill_id in skill metadata."
                st.rerun()
            if skill_id_a.strip().casefold() != skill_id_b.strip().casefold():
                st.session_state.comparison_status = "invalid_input"
                st.session_state.comparison_error = f"Mismatched skill_id: Version A is '{skill_id_a}' and Version B is '{skill_id_b}'."
                st.rerun()
            if not version_a or not version_b:
                st.session_state.comparison_status = "invalid_input"
                st.session_state.comparison_error = "Missing version string in skill metadata."
                st.rerun()
                
            # Scan original validated ZIP files
            report_a = ComparisonService.run_security_scan_for_version(subdir_a, selected_policy_path, bytes_a, name_a)
            report_b = ComparisonService.run_security_scan_for_version(subdir_b, selected_policy_path, bytes_b, name_b)
            
            # Build Pydantic View Model
            model_dict = ComparisonService.build_version_comparison_view_model(meta_a, meta_b, report_a, report_b)
            view_model = ComparisonService.validate_version_comparison_view_model(model_dict)
            
            st.session_state.comparison_result = view_model.model_dump()
            st.session_state.comparison_status = "completed"
            st.session_state.comparison_error = None
            st.rerun()
        except Exception as e:
            st.session_state.comparison_status = "error"
            st.session_state.comparison_error = str(e)
            st.rerun()

# Render status
if st.session_state.comparison_status == "invalid_input":
    st.error(f"⚠️ Validation Error: {st.session_state.comparison_error}")
    st.session_state.comparison_status = "idle"
elif st.session_state.comparison_status == "error":
    st.error(f"❌ Comparison Scan Error: {st.session_state.comparison_error}")
    st.session_state.comparison_status = "idle"
elif st.session_state.comparison_status in ["validating", "scanning"]:
    st.info("🔄 Running safety scans and extracting metadata. Please wait...")
elif st.session_state.comparison_status == "completed" and st.session_state.comparison_result:
    res = st.session_state.comparison_result
    
    # 1. Filenames and Warnings
    st.info(f"📁 **Version A File:** `{name_a}` | 📁 **Version B File:** `{name_b}`")
    
    if res.get("identical_version_warning"):
        st.warning("⚠️ **Warning: Identical Version Strings.** Both packages declare the same metadata version string.")

    # Download Button
    comparison_json_data = ExportHelper.generate_comparison_json(res)
    sanitized_filename = ExportHelper.sanitize_download_filename(f"comparison_{res.get('skill_id')}", "json")
    st.download_button(
        label="📥 Download Comparison JSON Export",
        data=comparison_json_data,
        file_name=sanitized_filename,
        mime="application/json"
    )

    # 2. Side-by-side Verdict Cards & Risk Scores
    st.header("🛡️ Security Verdict Comparison")
    col_v_a, col_v_b = st.columns(2)
    
    with col_v_a:
        v_a = res.get("security_verdict_a")
        r_a = res.get("deterministic_risk_score_a")
        st.subheader(f"Version A: {res.get('version_a')}")
        st.metric("Verdict", (v_a.upper() if v_a else 'UNKNOWN'))
        st.metric("Risk Score", f"{r_a}/100" if r_a is not None else "Not available")
        if r_a is not None:
            st.progress(r_a / 100.0)
            
    with col_v_b:
        v_b = res.get("security_verdict_b")
        r_b = res.get("deterministic_risk_score_b")
        st.subheader(f"Version B: {res.get('version_b')}")
        st.metric("Verdict", (v_b.upper() if v_b else 'UNKNOWN'))
        st.metric("Risk Score", f"{r_b}/100" if r_b is not None else "Not available")
        if r_b is not None:
            st.progress(r_b / 100.0)

    # 3. Metadata Changes
    st.header("📝 Metadata Diff Summary")
    meta_changes = res.get("metadata_fields_changed", {})
    if meta_changes:
        st.write("The following core metadata fields have been modified:")
        for field, values in meta_changes.items():
            st.markdown(f"* **{field}:** `{values[0]}` ➔ `{values[1]}`")
    else:
        st.success("No core metadata attributes changed.")

    # Metadata lists (tools, perms, deps, refs, endpoints)
    st.subheader("Package Resource Differences")
    
    col_lists_a, col_lists_b = st.columns(2)
    with col_lists_a:
        st.markdown("### 🔴 Removed Resources (In A but not B)")
        
        t_rem = res.get("tools_removed", [])
        p_rem = res.get("permissions_removed", [])
        d_rem = res.get("dependencies_removed", [])
        e_rem = res.get("endpoints_removed", [])
        r_rem = res.get("references_removed", [])
        
        if not any([t_rem, p_rem, d_rem, e_rem, r_rem]):
            st.info("No resources were removed.")
        else:
            if t_rem:
                st.markdown("**Tools:**")
                for x in t_rem: st.markdown(f"- `{x}`")
            if p_rem:
                st.markdown("**Permissions:**")
                for x in p_rem: st.markdown(f"- `{x}`")
            if d_rem:
                st.markdown("**Dependencies:**")
                for x in d_rem: st.markdown(f"- `{x}`")
            if e_rem:
                st.markdown("**Endpoints:**")
                for x in e_rem: st.markdown(f"- `{x}`")
            if r_rem:
                st.markdown("**References:**")
                for x in r_rem: st.markdown(f"- `{x}`")
                
    with col_lists_b:
        st.markdown("### 🟢 Added Resources (In B but not A)")
        
        t_add = res.get("tools_added", [])
        p_add = res.get("permissions_added", [])
        d_add = res.get("dependencies_added", [])
        e_add = res.get("endpoints_added", [])
        r_add = res.get("references_added", [])
        
        if not any([t_add, p_add, d_add, e_add, r_add]):
            st.info("No resources were added.")
        else:
            if t_add:
                st.markdown("**Tools:**")
                for x in t_add: st.markdown(f"- `{x}`")
            if p_add:
                st.markdown("**Permissions:**")
                for x in p_add: st.markdown(f"- `{x}`")
            if d_add:
                st.markdown("**Dependencies:**")
                for x in d_add: st.markdown(f"- `{x}`")
            if e_add:
                st.markdown("**Endpoints:**")
                for x in e_add: st.markdown(f"- `{x}`")
            if r_add:
                st.markdown("**References:**")
                for x in r_add: st.markdown(f"- `{x}`")

    # 4. Findings Diff
    st.header("🔍 Security Findings Comparison")
    
    added_findings = res.get("findings_added", [])
    resolved_findings = res.get("findings_resolved", [])
    unchanged_findings = res.get("findings_unchanged", [])
    
    with st.expander(f"🔴 Added Findings in Version B ({len(added_findings)})", expanded=True):
        if not added_findings:
            st.write("No new security findings introduced.")
        else:
            for idx, f in enumerate(added_findings, 1):
                st.markdown(f"**{idx}. {f.get('title')}** | `{f.get('rule_id')}` | Severity: **{f.get('severity')}**")
                st.markdown(f"- *File Path:* `{f.get('file_path')}`")
                st.markdown(f"- *Description:* {f.get('description')}")
                st.markdown("---")
                
    with st.expander(f"🟢 Resolved Findings in Version B ({len(resolved_findings)})", expanded=False):
        if not resolved_findings:
            st.write("No previous security findings resolved.")
        else:
            for idx, f in enumerate(resolved_findings, 1):
                st.markdown(f"**{idx}. {f.get('title')}** | `{f.get('rule_id')}` | Severity: **{f.get('severity')}**")
                st.markdown(f"- *File Path:* `{f.get('file_path')}`")
                st.markdown(f"- *Description:* {f.get('description')}")
                st.markdown("---")
                
    with st.expander(f"⚪ Unchanged Findings ({len(unchanged_findings)})", expanded=False):
        if not unchanged_findings:
            st.write("No unchanged security findings.")
        else:
            for idx, f in enumerate(unchanged_findings, 1):
                st.markdown(f"**{idx}. {f.get('title')}** | `{f.get('rule_id')}` | Severity: **{f.get('severity')}**")
                st.markdown(f"- *File Path:* `{f.get('file_path')}`")
                st.markdown(f"- *Description:* {f.get('description')}")
                st.markdown("---")

    # 5. Context Budget Comparison
    st.header("📉 Context Budget Diff")
    cb_a = res.get("context_budget_a", {})
    cb_b = res.get("context_budget_b", {})
    
    if cb_a or cb_b:
        col_cb_a, col_cb_b = st.columns(2)
        with col_cb_a:
            st.write("**Version A Token Totals:**")
            st.write(f"- Maximum possible: `{cb_a.get('maximum_possible_tokens', 0)}` tokens")
            st.write(f"- Automatic: `{cb_a.get('automatic_context_tokens', 0)}` tokens")
        with col_cb_b:
            st.write("**Version B Token Totals:**")
            st.write(f"- Maximum possible: `{cb_b.get('maximum_possible_tokens', 0)}` tokens")
            st.write(f"- Automatic: `{cb_b.get('automatic_context_tokens', 0)}` tokens")
    else:
        st.info("No context budget metrics recorded.")

    # 6. Behavioural Comparison (Unavailable)
    st.header("🧪 Behavioral Comparison")
    st.info(
        "Behavioural comparison is not available. Version A and Version B routing tests were not executed."
    )
