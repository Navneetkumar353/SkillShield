import streamlit as st
from app.ui.components.cards import (
    normalize_scan_status,
    resolve_security_verdict,
    resolve_display_risk_score,
    summarize_scan_report,
    normalize_findings,
    prepare_display_text
)

def render_executive_results():
    st.title("🛡️ Executive Security Verdict & Metrics")
    st.markdown("---")
    
    # 1. State Invalidation and Safeguard Checks
    if "scan_status" not in st.session_state or "scan_report" not in st.session_state:
        st.info("No active scan report. Please visit the Home page to perform a scan.")
        return
        
    raw_status = st.session_state.scan_status
    norm_status = normalize_scan_status(raw_status)
    report = st.session_state.scan_report
    
    # Check intermediate and empty states
    if norm_status in ("IDLE", "UNKNOWN"):
        st.info("No active security scan report found. Please return to the Home page to upload a skill package and run a security scan.")
        return
    elif norm_status == "VALIDATING":
        st.info("Validation is currently in progress. Verdicts and metrics will become available once the scan completes.")
        return
    elif norm_status == "SCANNING":
        st.info("Security scan is currently running. Please wait for the analysis to complete.")
        return
    elif norm_status == "INVALID_INPUT":
        st.error(f"Scan failed due to invalid input: {st.session_state.get('scan_error', 'Invalid file upload.')}")
        return
    elif norm_status == "ERROR":
        st.error(f"Scanner Execution Error: {st.session_state.get('scan_error', 'An unexpected scan error occurred.')}")
        return

    # Check for completed states (SUCCESS/PARTIAL)
    if not report:
        st.warning("No report data available for the current completed scan state.")
        return
        
    # Check for session status and report status consistency
    report_status = normalize_scan_status(report.get("scan_status"))
    if norm_status != report_status:
        st.error("State Mismatch Detected: Session status and report scan status disagree. Results cannot be verified as valid.")
        return

    # Partial scan warning
    if norm_status == "PARTIAL":
        st.warning("⚠️ Partial Scan Report: Some skills in the package failed parsing or verification checks. Results below represent parsed skills only.")

    # 2. Extract Verdict and Summarize
    verdict = resolve_security_verdict(report)
    risk_score = resolve_display_risk_score(report)
    summary = summarize_scan_report(report)

    # 3. Verdict Card Display
    with st.container():
        st.write("**Security Verdict:**")
        if verdict == "allow":
            st.success("🟢 SECURITY VERDICT: ALLOW")
        elif verdict == "review":
            st.warning("🟡 SECURITY VERDICT: REVIEW")
        elif verdict == "block":
            st.error("🔴 SECURITY VERDICT: BLOCK")
        else:
            st.info("⚪ Verdict: Not available")
            
        st.caption("SkillShield performs static analysis only. ALLOW does not indicate that uploaded code was executed or that execution permission was granted.")
        
    st.markdown("---")
    
    # 4. Scan Outcomes Summary Block
    st.markdown("### Scan Outcomes Summary")
    col_out1, col_out2, col_out3, col_out4, col_out5 = st.columns(5)
    with col_out1:
        st.metric("Scan Status", norm_status)
    with col_out2:
        if risk_score is not None:
            # Map risk level description
            if risk_score < 25:
                desc = "Low Risk"
            elif risk_score < 70:
                desc = "Moderate Risk"
            else:
                desc = "High / Critical Risk"
            st.metric("Overall Risk Score", f"{risk_score}/100", help=desc)
        else:
            st.metric("Overall Risk Score", "Not available")
    with col_out3:
        st.metric("Total Findings", summary["total_findings"])
    with col_out4:
        st.metric("Blocker Issues", summary["blocking_count"])
    with col_out5:
        st.metric("Skills Analyzed", summary["skills_count"])

    # 5. Provider Infrastructure Status Block
    st.markdown("### Provider Infrastructure Status")
    col_inf1, col_inf2, col_inf3 = st.columns(3)
    with col_inf1:
        st.metric("Semantic Provider", st.session_state.get("semantic_provider_status", "not_configured"))
    with col_inf2:
        st.metric("Local Router", st.session_state.get("local_router_status", "available"))
    with col_inf3:
        st.metric("Gemini Router", st.session_state.get("gemini_router_status", "not_configured"))

    st.markdown("---")

    # 6. Context Limit Indicators
    st.markdown("### 📦 Context Budget Summary")
    p_context = report.get("package_context_analysis")
    if p_context and isinstance(p_context, dict):
        limit = p_context.get("package_policy_limit", "Not available")
        violation = p_context.get("package_policy_violation", False)
        
        col_t1, col_t2, col_t3 = st.columns(3)
        with col_t1:
            st.metric("Always-Loaded Footprint", f"{p_context.get('package_always_loaded_tokens', 0)} tokens")
        with col_t2:
            st.metric("Automatic Context Load", f"{p_context.get('package_automatic_context_tokens', 0)} tokens")
        with col_t3:
            limit_str = f"{limit} tokens" if isinstance(limit, int) else "Not available"
            viol_str = "⚠️ EXCEEDED" if violation else "🟢 COMPLIANT"
            st.metric("Active Policy Limit", limit_str, delta=viol_str, delta_color="inverse" if violation else "normal",
                      help="Maximum token budget enforced by the active policy (max_package_tokens).")
    else:
        st.text("Context Budget: Not available")

    # 7. Key Blocking Reasons Section
    st.markdown("---")
    st.markdown("### 🚫 Key Blocking Violations")
    st.caption("Shown below: unique policy rule violations only.")
    
    findings = normalize_findings(report)
    blocking_findings = [f for f in findings if f.get("blocking_state") == "blocking"]
    
    if blocking_findings:
        seen_rules = set()
        unique_blockers = []
        for f in blocking_findings:
            r_id = f.get("rule_id")
            if r_id not in seen_rules:
                seen_rules.add(r_id)
                unique_blockers.append(f)
                
        for idx, f in enumerate(unique_blockers):
            basis = f.get("blocking_basis", "Policy Rule Violation")
            st.error(f"**[{basis}] Rule {f.get('rule_id')}** in Skill `{f.get('skill_id')}`: {prepare_display_text(f.get('title'))}")
            st.markdown(f"**Description:** {prepare_display_text(f.get('description'))}")
            st.markdown(f"**Recommendation:** {prepare_display_text(f.get('recommendation'))}")
            st.markdown("---")
    else:
        st.success("No blocking policy violations detected in the scanned skill package.")

    # 8. Export Actions Block
    st.markdown("### 📥 Export Reports")
    col_ex1, col_ex2 = st.columns(2)
    from app.ui.components.exports import ExportHelper
    with col_ex1:
        json_data = ExportHelper.generate_json_export(report)
        sanitized_json_name = ExportHelper.sanitize_download_filename(f"scan_report_{report.get('skill_id', 'package')}", "json")
        st.download_button(
            label="Download JSON Export",
            data=json_data,
            file_name=sanitized_json_name,
            mime="application/json"
        )
    with col_ex2:
        md_data = ExportHelper.generate_executive_summary_md(report)
        sanitized_md_name = ExportHelper.sanitize_download_filename(f"scan_summary_{report.get('skill_id', 'package')}", "md")
        st.download_button(
            label="Download Executive Summary Markdown",
            data=md_data,
            file_name=sanitized_md_name,
            mime="text/markdown"
        )

if __name__ == "__main__":
    render_executive_results()
