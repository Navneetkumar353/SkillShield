import streamlit as st
from app.ui.components.cards import normalize_scan_status, prepare_display_text
from app.ui.components.graph import (
    normalize_relationships,
    sort_relationships,
    extract_nodes_from_report,
    count_relationship_types,
    calculate_advisory_distribution,
    generate_dot_graph,
    check_graph_size_eligible,
    filter_relationships
)

def render_skill_graph_page():
    st.title("📊 Skill Compatibility Graph")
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
        st.info("Validation is currently in progress. Skill Graph will become available once the scan completes.")
        return
    elif norm_status == "SCANNING":
        st.info("Security scan is currently running. Please wait for the analysis to complete.")
        return
    elif norm_status == "INVALID_INPUT":
        st.error("No compatibility graph available for invalid package uploads.")
        return
    elif norm_status == "ERROR":
        st.error("No compatibility graph available due to execution error.")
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
        st.warning("⚠️ Partial Scan: Listing relationships for successfully parsed skills only.")

    # 2. Extract Data
    raw_rels = report.get("compatibility_graph", [])
    report_skills = report.get("skills", {})
    
    # Normalize
    norm_rels = normalize_relationships(raw_rels)
    nodes = extract_nodes_from_report(norm_rels, report_skills)
    
    # Counts
    rel_counts = count_relationship_types(norm_rels)
    adv_dist = calculate_advisory_distribution(norm_rels)

    # 3. Summary Cards Block
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Skills", len(nodes))
    with col2:
        st.metric("Relationships", len(norm_rels))
    with col3:
        st.metric("Semantic Overlaps", rel_counts["semantic_overlap"])
    with col4:
        st.metric("Instruction Conflicts", rel_counts["instruction_conflict"])

    col5, col6, col7, col8 = st.columns(4)
    with col5:
        st.metric("Shared Resources", rel_counts["shared_resource"])
    with col6:
        st.metric("Dependencies", rel_counts["dependency"])
    with col7:
        st.metric("Informational", adv_dist["informational"])
    with col8:
        st.metric("Review Advisory", adv_dist["review"])

    # 4. Warnings and Disclaimers
    st.info(
        "💡 **Advisory Notice**: SkillGraph edges are compatibility advisories, not security verdicts. "
        "They do not change the deterministic BLOCK/REVIEW/ALLOW decision."
    )
    
    if len(nodes) > 0 and len(norm_rels) == 0:
        st.caption("No relationships detected — all Skills are isolated.")
        
    st.markdown("---")

    # 5. Visualizer vs. Table Tabs
    st.markdown("#### 🗺️ Map Legend")
    st.markdown("- 🔴 **Dashed Edge**: Instruction Conflict\n- 🟡 **Solid Edge**: Semantic Overlap\n- ⚫ **Dotted Edge**: Shared Resource / Dependency")
    
    tab_graph, tab_table = st.tabs(["🖼️ Visual Graph", "📋 Relationship Table"])

    with tab_graph:
        eligible = check_graph_size_eligible(nodes, threshold=25)
        if eligible:
            try:
                dot_str = generate_dot_graph(norm_rels, nodes)
                st.graphviz_chart(dot_str)
            except Exception as e:
                st.error(f"Error rendering Graphviz chart: {e}")
                st.info("Switch to the Relationship Table tab to browse compatibility details.")
        else:
            st.warning(
                f"⚠️ Graph size too large: The package contains {len(nodes)} skills, which exceeds "
                "the visual rendering threshold of 25 nodes. Visual rendering has been disabled for readability."
            )
            st.info("Switch to the Relationship Table tab to browse compatibility details.")

    with tab_table:
        st.markdown("### 🔍 Search & Filter Relationships")
        
        # Sidebar or local dropdown filters
        col_f1, col_f2 = st.columns(2)
        with col_f1:
            sel_type = st.selectbox(
                "Relationship Type",
                options=["All", "Semantic_overlap", "Instruction_conflict", "Shared_tools", "Shared_permissions", "Shared_endpoints", "Dependency"]
            )
        with col_f2:
            sel_adv = st.selectbox(
                "Advisory Level",
                options=["All", "Informational", "Review"]
            )
            
        txt_search = st.text_input("Search skills, tools, permissions...", value="")
        
        # Filter & Sort
        filtered = filter_relationships(
            relationships=norm_rels,
            rel_type=None if sel_type == "All" else sel_type.lower(),
            advisory_level=None if sel_adv == "All" else sel_adv,
            search_query=txt_search
        )
        sorted_rels = sort_relationships(filtered)
        
        st.markdown(f"**Showing {len(sorted_rels)} of {len(norm_rels)} relationships**")
        
        if not sorted_rels:
            st.info("No relationships match the current search criteria.")
        else:
            # Dropdown for drill-down selectbox
            options_labels = [f"{r['skill_a_id']} ↔ {r['skill_b_id']} ({r['advisory_level'].upper()})" for r in sorted_rels]
            selected_idx = st.selectbox("Select a relationship to inspect details:", range(len(options_labels)), format_func=lambda i: options_labels[i])
            st.caption("Advisory levels: INFORMATIONAL (informational only) or REVIEW (human verification recommended).")
            
            selected_rel = sorted_rels[selected_idx]
            
            # Drill-down Pane
            st.markdown(f"#### 🔎 Drill-down Details: `{selected_rel['skill_a_id']}` ↔ `{selected_rel['skill_b_id']}`")
            
            col_d1, col_d2 = st.columns(2)
            with col_d1:
                st.write(f"**Stable Relationship ID:** `{selected_rel['stable_relationship_id']}`")
            with col_d2:
                adv = selected_rel['advisory_level'].upper()
                if adv == "REVIEW":
                    st.warning(f"⚠️ Advisory Level: **{adv}**")
                else:
                    st.info(f"ℹ️ Advisory Level: **{adv}**")
                    
            st.write(f"**Active Relationship Categories:** {', '.join(selected_rel['relationship_types'])}")
            
            # Semantic Overlap Details
            overlap = selected_rel.get("overlap_analysis") or {}
            if overlap and overlap.get("overlap_class", "unrelated") != "unrelated":
                with st.container():
                    st.markdown("**🧠 Semantic Overlap Details**")
                    st.write(f"- **Class:** {overlap.get('overlap_class')}")
                    st.write(f"- **Confidence:** {overlap.get('confidence_label')} (Score: {overlap.get('confidence_score')})")
                    st.write(f"- **Explanation:** {prepare_display_text(overlap.get('explanation'))}")
                    
                    evidence_list = overlap.get("structured_evidence", [])
                    if evidence_list:
                        st.markdown("**Overlap Evidence Excerpts:**")
                        for idx, ev in enumerate(evidence_list):
                            st.write(f"**Evidence #{idx+1} (Skill: `{ev.get('skill_id')}`, File: `{ev.get('source_file')}`):**")
                            st.code(prepare_display_text(ev.get("evidence_excerpt"), limit=300))
            
            # Instruction Conflict Details
            conflict = selected_rel.get("conflict_analysis") or {}
            if conflict and conflict.get("conflict_types"):
                with st.container():
                    st.markdown("**⚔️ Instruction Conflict Details**")
                    st.write(f"- **Conflict Types:** {', '.join(conflict.get('conflict_types'))}")
                    st.write(f"- **Confidence:** {conflict.get('confidence_label')} (Score: {conflict.get('confidence_score')})")
                    st.write(f"- **Explanation:** {prepare_display_text(conflict.get('explanation'))}")
                    
                    evidence_list = conflict.get("structured_evidence", [])
                    if evidence_list:
                        st.markdown("**Conflict Evidence Excerpts:**")
                        for idx, ev in enumerate(evidence_list):
                            st.write(f"**Evidence #{idx+1} (Skill: `{ev.get('skill_id')}`, File: `{ev.get('source_file')}`):**")
                            st.code(prepare_display_text(ev.get("evidence_excerpt"), limit=300))
                            
            # Shared resources tabs/blocks
            st.markdown("**🛠️ Shared Elements**")
            col_e1, col_e2, col_e3 = st.columns(3)
            with col_e1:
                st.write("**Shared Tools**")
                if selected_rel["shared_tools"]:
                    for t in selected_rel["shared_tools"]:
                        st.write(f"- `{t}`")
                else:
                    st.text("None")
            with col_e2:
                st.write("**Shared Permissions**")
                if selected_rel["shared_permissions"]:
                    for p in selected_rel["shared_permissions"]:
                        st.write(f"- `{p}`")
                else:
                    st.text("None")
            with col_e3:
                st.write("**Shared Endpoints**")
                if selected_rel["shared_endpoints"]:
                    for e in selected_rel["shared_endpoints"]:
                        st.write(f"- `{e}`")
                else:
                    st.text("None")
                    
            if selected_rel["dependencies"]:
                st.write("**Dependencies:**")
                for d in selected_rel["dependencies"]:
                    st.write(f"- `{d}`")

    # 6. Context Budget CSV export block
    st.markdown("---")
    st.markdown("### 📥 Export Compatibility Data")
    from app.ui.components.exports import ExportHelper
    csv_data = ExportHelper.generate_context_budget_csv(report.get("context_budget_analysis", {}))
    sanitized_name = ExportHelper.sanitize_download_filename("context_budget_report", "csv")
    st.download_button(
        label="Download Context Budget CSV",
        data=csv_data,
        file_name=sanitized_name,
        mime="text/csv"
    )

if __name__ == "__main__":
    render_skill_graph_page()
