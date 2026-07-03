import streamlit as st
from app.ui.components.cards import (
    normalize_scan_status,
    normalize_findings,
    filter_findings,
    sort_findings,
    prepare_display_text
)

def render_findings_explorer():
    st.title("🔍 Findings Explorer")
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
        st.info("Validation is currently in progress. Findings Explorer will become available once the scan completes.")
        return
    elif norm_status == "SCANNING":
        st.info("Security scan is currently running. Please wait for the analysis to complete.")
        return
    elif norm_status == "INVALID_INPUT":
        st.error("No findings list available for invalid package uploads.")
        return
    elif norm_status == "ERROR":
        st.error("No findings list available due to execution error.")
        return

    # Check completed states
    if not report:
        st.warning("No report data available for the current completed scan state.")
        return
        
    # Check session/report consistency
    report_status = normalize_scan_status(report.get("scan_status"))
    if norm_status != report_status:
        st.error("State Mismatch Detected: Session status and report scan status disagree. Results cannot be verified as valid.")
        return

    # Partial scan warning
    if norm_status == "PARTIAL":
        st.warning("⚠️ Partial Scan: Listing findings from successfully parsed skills only.")

    # 2. Extract and Normalize Findings
    all_findings = normalize_findings(report)
    if not all_findings:
        st.info("No findings were recorded in the available scan results.")
        return
 
    # 3. Sidebar Filters
    st.sidebar.title("🔍 Filter Findings")
    st.sidebar.caption("Filters apply client-side. No rescan is triggered.")
    
    # Extract unique filter values for dropdowns
    categories = sorted(list(set(str(f.get("category", "General")) for f in all_findings)))
    scanners = sorted(list(set(str(f.get("scanner", "General")) for f in all_findings)))
    skills = sorted(list(set(str(f.get("skill_id", "General")) for f in all_findings)))
    rules = sorted(list(set(str(f.get("rule_id", "General")) for f in all_findings)))

    # Reset button handling
    if st.sidebar.button("Reset All Filters"):
        st.session_state.filter_severity = "All"
        st.session_state.filter_category = "All"
        st.session_state.filter_scanner = "All"
        st.session_state.filter_origin = "All"
        st.session_state.filter_blocking = "All"
        st.session_state.filter_skill_id = "All"
        st.session_state.filter_rule_id = "All"
        st.session_state.filter_search = ""
        st.rerun()

    # Initialize select widget states
    if "filter_severity" not in st.session_state:
        st.session_state.filter_severity = "All"
    if "filter_category" not in st.session_state:
        st.session_state.filter_category = "All"
    if "filter_scanner" not in st.session_state:
        st.session_state.filter_scanner = "All"
    if "filter_origin" not in st.session_state:
        st.session_state.filter_origin = "All"
    if "filter_blocking" not in st.session_state:
        st.session_state.filter_blocking = "All"
    if "filter_skill_id" not in st.session_state:
        st.session_state.filter_skill_id = "All"
    if "filter_rule_id" not in st.session_state:
        st.session_state.filter_rule_id = "All"
    if "filter_search" not in st.session_state:
        st.session_state.filter_search = ""

    # Filter input widgets
    sel_severity = st.sidebar.selectbox(
        "Severity",
        options=["All", "Critical", "High", "Medium", "Low", "Informational"],
        index=["All", "Critical", "High", "Medium", "Low", "Informational"].index(st.session_state.filter_severity),
        key="filter_severity_widget"
    )
    st.session_state.filter_severity = sel_severity

    sel_category = st.sidebar.selectbox(
        "Category",
        options=["All"] + categories,
        index=(["All"] + categories).index(st.session_state.filter_category) if st.session_state.filter_category in (["All"] + categories) else 0,
        key="filter_category_widget"
    )
    st.session_state.filter_category = sel_category

    sel_scanner = st.sidebar.selectbox(
        "Scanner / Source",
        options=["All"] + scanners,
        index=(["All"] + scanners).index(st.session_state.filter_scanner) if st.session_state.filter_scanner in (["All"] + scanners) else 0,
        key="filter_scanner_widget"
    )
    st.session_state.filter_scanner = sel_scanner

    sel_origin = st.sidebar.selectbox(
        "Scan Origin",
        options=["All", "Deterministic", "Semantic"],
        index=["All", "Deterministic", "Semantic"].index(st.session_state.filter_origin),
        key="filter_origin_widget"
    )
    st.session_state.filter_origin = sel_origin

    sel_blocking = st.sidebar.selectbox(
        "Blocking State",
        options=["All", "Blocking", "Non-blocking", "Unknown"],
        index=["All", "Blocking", "Non-blocking", "Unknown"].index(st.session_state.filter_blocking),
        key="filter_blocking_widget"
    )
    st.session_state.filter_blocking = sel_blocking

    sel_skill = st.sidebar.selectbox(
        "Skill ID",
        options=["All"] + skills,
        index=(["All"] + skills).index(st.session_state.filter_skill_id) if st.session_state.filter_skill_id in (["All"] + skills) else 0,
        key="filter_skill_widget"
    )
    st.session_state.filter_skill_id = sel_skill

    sel_rule = st.sidebar.selectbox(
        "Rule ID",
        options=["All"] + rules,
        index=(["All"] + rules).index(st.session_state.filter_rule_id) if st.session_state.filter_rule_id in (["All"] + rules) else 0,
        key="filter_rule_widget"
    )
    st.session_state.filter_rule_id = sel_rule

    txt_search = st.sidebar.text_input(
        "Search text...",
        value=st.session_state.filter_search,
        key="filter_search_widget"
    )
    st.session_state.filter_search = txt_search

    # Map detector type for filtering
    det_type_map = "All"
    if st.session_state.filter_origin == "Deterministic":
        det_type_map = "deterministic"
    elif st.session_state.filter_origin == "Semantic":
        det_type_map = "semantic"

    # Map blocking state for filtering
    block_state_map = "All"
    if st.session_state.filter_blocking == "Blocking":
        block_state_map = "blocking"
    elif st.session_state.filter_blocking == "Non-blocking":
        block_state_map = "non_blocking"
    elif st.session_state.filter_blocking == "Unknown":
        block_state_map = "unknown"

    # 4. Filter and Sort findings
    filtered_findings = filter_findings(
        findings=all_findings,
        severity=None if st.session_state.filter_severity == "All" else st.session_state.filter_severity,
        category=None if st.session_state.filter_category == "All" else st.session_state.filter_category,
        scanner=None if st.session_state.filter_scanner == "All" else st.session_state.filter_scanner,
        detector_type=None if det_type_map == "All" else det_type_map,
        blocking_state=None if block_state_map == "All" else block_state_map,
        skill_id=None if st.session_state.filter_skill_id == "All" else st.session_state.filter_skill_id,
        rule_id=None if st.session_state.filter_rule_id == "All" else st.session_state.filter_rule_id,
        search_query=st.session_state.filter_search
    )

    sorted_findings = sort_findings(filtered_findings)

    # 5. Display findings list
    col_out, col_csv = st.columns([2, 1])
    with col_out:
        st.markdown(f"**Showing {len(sorted_findings)} of {len(all_findings)} findings**")
    with col_csv:
        from app.ui.components.exports import ExportHelper
        csv_data = ExportHelper.generate_findings_csv(sorted_findings)
        sanitized_csv_name = ExportHelper.sanitize_download_filename("findings_report", "csv")
        st.download_button(
            label="Download Findings CSV",
            data=csv_data,
            file_name=sanitized_csv_name,
            mime="text/csv"
        )
    
    if not sorted_findings:
        st.info("No findings match the current filters.")
        return

    for idx, f in enumerate(sorted_findings):
        sev = str(f.get("severity", "informational")).upper()
        b_state = f.get("blocking_state", "non_blocking")
        if b_state == "blocking":
            b_tag = " [🚫 BLOCKING]"
        elif b_state == "non_blocking":
            b_tag = " [🟢 NON-BLOCKING]"
        else:
            b_tag = " [⚪ UNKNOWN]"
        
        header = f"[{sev}] Skill: {f.get('skill_id')} | Rule: {f.get('rule_id')} | {f.get('title')}{b_tag}"
        
        with st.expander(header):
            st.markdown(f"**Category:** {f.get('category')} | **Source:** {f.get('scanner')} | **Origin:** {str(f.get('detector_type')).title()}")
            st.markdown(f"**Description:** {prepare_display_text(f.get('description'))}")
            
            # Evidence block
            evidence = f.get("evidence")
            if evidence:
                st.markdown("**Evidence:**")
                st.code(prepare_display_text(evidence, limit=500))
                st.caption("[REDACTED] marks removed credentials. [TRUNCATED] marks long evidence.")
                
            # Impact block
            impact = f.get("impact")
            if impact:
                st.markdown(f"**Threat Impact:** {prepare_display_text(impact)}")
                
            # Recommendation block
            rec = f.get("recommendation")
            if rec:
                st.markdown(f"**Remediation Guidance:** {prepare_display_text(rec)}")

            if f.get("blocking_basis"):
                st.info(f"**Blocking Basis:** {f.get('blocking_basis')}")

if __name__ == "__main__":
    render_findings_explorer()
