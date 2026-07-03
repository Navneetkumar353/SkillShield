import sys
from pathlib import Path

# Add workspace root to PYTHONPATH dynamically to prevent ModuleNotFoundError
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

import io
import os
import zipfile
import streamlit as st

from app.ui.state import (
    init_session_state,
    compute_scan_sig,
    check_sig_invalidation
)
from app.ui.services.scan_service import ScanService
from app.ui.components.theme import (
    COLOR_ALLOW, COLOR_REVIEW, COLOR_BLOCK, COLOR_NEUTRAL, PROVIDER_STATUS_LABELS
)
from app.ui.components.cards import summarize_scan_report

# 1. Mixed Security Demo Whitelist builder
DEMO_WHITELIST = [
    "python_expert",
    "safe_code_reviewer",
    "read_only_database_skill",
    "malicious_utility",
    "destructive_database_skill",
    "unsafe_code_reviewer"
]

def build_demo_zip() -> bytes:
    """
    Assembles a ZIP in memory containing only the whitelisted sample skills.
    Ensures no evaluation or regression datasets are included.
    """
    base_dir = Path(__file__).resolve().parent.parent.parent
    sample_skills_dir = base_dir / "data" / "sample_skills"

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as zf:
        for skill_dir_name in DEMO_WHITELIST:
            skill_dir = sample_skills_dir / skill_dir_name
            if skill_dir.exists() and skill_dir.is_dir():
                for file_path in skill_dir.rglob("*"):
                    if file_path.is_file():
                        # Prevent any accidental inclusion of evaluation data
                        if "evaluation" in file_path.parts:
                            continue
                        # Relative path inside the ZIP
                        rel_path = file_path.relative_to(sample_skills_dir)
                        zf.write(file_path, rel_path)
    return zip_buffer.getvalue()

def main():
    st.set_page_config(
        page_title="SkillShield Security Gateway",
        page_icon="🛡️",
        layout="wide"
    )

    # Initialize session state variables
    init_session_state()

    st.title("🛡️ SkillShield Security Gateway")
    st.caption("A pre-deployment security, quality, compatibility, context, and behavioural gate for Agent Skills.")
    st.markdown("---")

    # Discovery of policies
    base_dir = Path(__file__).resolve().parent.parent.parent
    policies_dir = base_dir / "data" / "policies"
    policy_files = []
    if policies_dir.exists() and policies_dir.is_dir():
        policy_files = list(policies_dir.glob("*.yaml")) + list(policies_dir.glob("*.yml"))

    policy_options = {p.name: p for p in policy_files}

    # If no policies found, mock/warn
    if not policy_options:
        st.warning("No policy configuration files discovered under `data/policies/`.")
        return

    # Sidebar Configuration
    st.sidebar.title("⚙️ Scan Settings")

    # Quick Demo container (placed at the top so it is highly visible)
    with st.sidebar.container():
        st.sidebar.subheader("📦 Quick Demo")
        if st.sidebar.button("Load Mixed Security Demo"):
            st.session_state.uploaded_filename = "mixed_security_demo.zip"
            st.session_state.scan_bytes = build_demo_zip()
            st.sidebar.success("Loaded Mixed Security Demo package!")
            st.rerun()

    st.sidebar.markdown("---")

    selected_policy_name = st.sidebar.selectbox(
        "Active Security Policy",
        options=list(policy_options.keys())
    )
    selected_policy_path = policy_options[selected_policy_name]
    st.session_state.selected_policy = selected_policy_path

    has_key = bool(os.environ.get("GEMINI_API_KEY"))
    semantic_enabled = st.sidebar.checkbox(
        "Enable Semantic Scans",
        value=False if not has_key else st.session_state.semantic_enabled,
        disabled=not has_key
    )
    st.session_state.semantic_enabled = semantic_enabled

    selected_budget = 1
    if semantic_enabled:
        from app.config import SKILLSHIELD_MAX_PROVIDER_CALLS
        try:
            from app.config import _parse_max_calls
            cap = _parse_max_calls()
        except Exception:
            cap = SKILLSHIELD_MAX_PROVIDER_CALLS

        choices = [1]
        if cap >= 3:
            choices.append(3)
        if cap >= 5:
            choices.append(5)

        selected_budget = st.sidebar.selectbox(
            "Call Budget (requests)",
            options=choices,
            index=choices.index(st.session_state.selected_budget) if st.session_state.selected_budget in choices else 0
        )
    st.session_state.selected_budget = selected_budget

    fast_mode = st.sidebar.checkbox(
        "Enable Fast Mode",
        value=st.session_state.fast_mode
    )
    st.session_state.fast_mode = fast_mode

    # Dynamic status evaluation before scan starts or after signature invalidation
    if st.session_state.scan_report is None:
        if not has_key:
            st.session_state.semantic_provider_status = "not_configured"
        else:
            if semantic_enabled:
                st.session_state.semantic_provider_status = "configured_ready"
            else:
                st.session_state.semantic_provider_status = "configured_disabled"

    if st.session_state.semantic_provider_status == "configured_ready":
        st.sidebar.info(
            f"Gemini semantic analysis is enabled. This scan may make at most {selected_budget} physical Gemini API requests.\n\n"
            "Please note: 'Configured — ready' status indicates the API key configuration exists locally, but active authentication has not yet been verified against the provider."
        )

    # Status Indicators Block
    st.sidebar.markdown("---")
    st.sidebar.subheader("🔌 Connection Status")

    key_configured = "Configured" if os.environ.get("GEMINI_API_KEY") else "Missing"
    key_color = COLOR_ALLOW if os.environ.get("GEMINI_API_KEY") else COLOR_REVIEW
    key_icon = "🟢" if os.environ.get("GEMINI_API_KEY") else "⚠️"

    sem_info = PROVIDER_STATUS_LABELS.get(st.session_state.semantic_provider_status, PROVIDER_STATUS_LABELS["unavailable"])
    gem_info = PROVIDER_STATUS_LABELS.get(st.session_state.gemini_router_status, PROVIDER_STATUS_LABELS["unavailable"])
    loc_info = PROVIDER_STATUS_LABELS.get(st.session_state.local_router_status, PROVIDER_STATUS_LABELS["unavailable"])

    status_md = f"""
| Component | Status |
|---|---|
| **GEMINI_API_KEY** | <span style="color:{key_color}">{key_icon} {key_configured}</span> |
| **Semantic Provider** | <span style="color:{sem_info['color']}">{sem_info['icon']} {sem_info['label']}</span> |
| **Gemini Router** | <span style="color:{gem_info['color']}">{gem_info['icon']} {gem_info['label']}</span> |
| **Local Router** | <span style="color:{loc_info['color']}">{loc_info['icon']} {loc_info['label']}</span> |
"""
    st.sidebar.markdown(status_md, unsafe_allow_html=True)

    st.sidebar.markdown("---")

    # Main Upload Form
    uploaded_file = st.file_uploader(
        "Upload Skill Package (.zip) or Single Manifest (.md) (max 50 MB, ZIP or MD)",
        type=["zip", "md"]
    )

    # Sync uploader to session state
    if uploaded_file is not None:
        # Check if it was a new upload to avoid clearing state on simple reruns
        if st.session_state.uploaded_filename != uploaded_file.name:
            st.session_state.uploaded_filename = uploaded_file.name
            st.session_state.scan_bytes = uploaded_file.getvalue()
            st.rerun()

    # Input verification checks
    if st.session_state.uploaded_filename:
        st.info(f"Target file: `{st.session_state.uploaded_filename}` (Ready for scan)")

        # Calculate fingerprint and invalidate cache if inputs changed
        scan_sig_val = compute_scan_sig(
            st.session_state.scan_bytes,
            selected_policy_name,
            semantic_enabled,
            fast_mode,
            selected_budget
        )
        check_sig_invalidation(scan_sig_val)

        # Restore cached report if inputs match last executed run
        if st.session_state.last_executed_scan_signature == scan_sig_val:
            st.session_state.scan_report = st.session_state.last_scan_report

        # Check Mixed Security Demo constraint to conditionally disable button
        is_mixed_budget_1 = (st.session_state.uploaded_filename == "mixed_security_demo.zip" and semantic_enabled and selected_budget == 1)

        # Action Buttons
        col1, col2 = st.columns(2)
        with col1:
            if is_mixed_budget_1:
                st.button("Run Security Scan", type="primary", disabled=True)
                st.error("Semantic analysis is not supported for the Mixed Security Demo under a budget of 1 request. Please turn semantic mode OFF or upload one Skill manifest.")
            elif st.session_state.scan_status == "idle":
                if st.button("Run Security Scan", type="primary"):
                    st.session_state.scan_status = "scanning"
                    st.session_state.explicit_scan_submitted = True
                    st.rerun()
            elif st.session_state.scan_status == "scanning":
                st.button("Scanning...", disabled=True)

        with col2:
            if st.button("Reset File Upload"):
                st.session_state.uploaded_filename = None
                st.session_state.scan_bytes = None
                st.session_state.scan_status = "idle"
                st.session_state.scan_report = None
                st.session_state.scan_error = None
                st.session_state.scan_sig = None
                st.session_state.explicit_scan_submitted = False
                st.session_state.last_executed_scan_signature = None
                st.session_state.last_scan_report = None
                st.rerun()

        # Handle Scanning execution
        if st.session_state.scan_status == "scanning":
            if not st.session_state.get("explicit_scan_submitted", False):
                st.session_state.scan_status = "idle"
                st.rerun()

            with st.spinner("Analyzing skill package boundaries and policies..."):
                res = ScanService.run_scan(
                    uploaded_bytes=st.session_state.scan_bytes,
                    filename=st.session_state.uploaded_filename,
                    policy_path=selected_policy_path,
                    semantic_enabled=semantic_enabled,
                    fast_mode=fast_mode,
                    selected_budget=selected_budget
                )
                st.session_state.scan_status = res["scan_status"]
                st.session_state.scan_error = res["scan_error"]
                st.session_state.scan_report = res["scan_report"]
                st.session_state.semantic_provider_status = res["semantic_provider_status"]

                if res["scan_status"] == "success":
                    st.session_state.last_executed_scan_signature = scan_sig_val
                    st.session_state.last_scan_report = res["scan_report"]

                st.session_state.explicit_scan_submitted = False
                st.rerun()

        # Display Scan Results
        if st.session_state.scan_status in ["success", "partial"]:
            report = st.session_state.scan_report
            overall_verdict = report.get("overall_verdict")

            # Wording and Verdict displays
            if overall_verdict == "allow":
                st.success("🟢 SECURITY VERDICT: ALLOW")
            elif overall_verdict == "review":
                st.warning("🟡 SECURITY VERDICT: REVIEW")
            elif overall_verdict == "block":
                st.error("🔴 SECURITY VERDICT: BLOCK")
            else:
                st.info(f"⚪ Verdict: {overall_verdict}")

            # Wording Requirement
            st.info(
                "ℹ️ **ALLOW** means that no blocking finding was identified under the selected policy. "
                "SkillShield never executes uploaded code, and routing selection does not grant execution permission."
            )

            # Navigation links
            st.markdown("### 🗺️ Navigation Guidance")
            col_nav1, col_nav2, col_nav3 = st.columns(3)
            with col_nav1:
                st.page_link("pages/1_Executive_Results.py", label="View Executive Summary", icon="🛡️")
            with col_nav2:
                st.page_link("pages/2_Findings_Explorer.py", label="Explore All Findings", icon="🔍")
            with col_nav3:
                st.page_link("pages/3_SkillGraph.py", label="View SkillGraph Map", icon="📊")

            # Display findings count summary
            summary = summarize_scan_report(report)
            st.subheader("Findings Summary")

            col_f1, col_f2, col_f3, col_f4, col_f5, col_f6 = st.columns(6)
            col_f1.metric("Blocking", summary["blocking_count"])
            col_f2.metric("Critical", summary["critical_count"])
            col_f3.metric("High", summary["high_count"])
            col_f4.metric("Medium", summary["medium_count"])
            col_f5.metric("Low", summary["low_count"])
            col_f6.metric("Informational", summary["info_count"])

            if not report.get("findings", []):
                st.info("No findings were recorded in the available scan results.")

            if st.session_state.scan_status == "partial":
                st.warning("Partial Scan: Some skills in the package failed parsing or verification checks.")

        elif st.session_state.scan_status == "invalid_input":
            st.error(f"Invalid Upload: {st.session_state.scan_error}")
        elif st.session_state.scan_status == "error":
            st.error(f"Scanner Execution Error: {st.session_state.scan_error}")

    else:
        st.write("Please upload a file or load the mixed security demo to begin.")

if __name__ == "__main__":
    main()
