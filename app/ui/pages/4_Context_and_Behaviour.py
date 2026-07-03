import streamlit as st
from app.ui.components.cards import normalize_scan_status, prepare_display_text
from app.ui.components.graph import (
    calculate_context_summary,
    normalize_context_rows,
    normalize_context_components,
    normalize_behaviour_results,
    calculate_behaviour_summary,
    filter_behaviour_results,
    format_confidence,
    format_latency
)

def render_context_and_behaviour_page():
    st.title("📦 Context Budget & Behaviour Explorer")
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
        st.info("Validation is currently in progress. Context & Behaviour Explorer will become available once the scan completes.")
        return
    elif norm_status == "SCANNING":
        st.info("Security scan is currently running. Please wait for the analysis to complete.")
        return
    elif norm_status == "INVALID_INPUT":
        st.error("No context budget or behaviour logs available for invalid package uploads.")
        return
    elif norm_status == "ERROR":
        st.error("No context budget or behaviour logs available due to execution error.")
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
        st.warning("⚠️ Partial Scan: Listing context budget and behaviour data for successfully parsed skills only.")

    tab_context, tab_behaviour = st.tabs(["📦 Context Budget", "🤖 Behavioural Routing"])

    with tab_context:
        st.markdown("### 📦 Package Context Footprint")
        
        # Package Summary
        summary = calculate_context_summary(report)
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Total Skills", summary["total_skills"])
            st.metric("Always-Loaded Footprint", f"{summary['package_always_loaded_tokens']} tokens")
        with col2:
            st.metric("Automatic Load Cost", f"{summary['package_automatic_context_tokens']} tokens")
            st.metric("Maximum Possible Footprint", f"{summary['package_maximum_possible_tokens']} tokens")
        with col3:
            limit = summary["package_policy_limit"]
            limit_str = f"{limit} tokens" if limit else "Not available"
            violation = summary["package_policy_violation"]
            viol_str = "⚠️ EXCEEDED" if violation else "🟢 COMPLIANT"
            st.metric("Active Policy Limit", limit_str, delta=viol_str, delta_color="inverse" if violation else "normal")
            
            largest_id = summary["largest_skill_id"]
            largest_tokens = summary["largest_skill_tokens"]
            st.metric("Largest Skill Footprint", f"{largest_tokens} tokens", help=f"Skill: {largest_id}")
            
        if summary["skills_exceeding_policy"]:
            st.error(f"🚫 **Policy Violations**: The following skills exceed the context budget: `{', '.join(summary['skills_exceeding_policy'])}`")
        else:
            st.success("🟢 All skills conform to the active package context limit policy.")

        # Disclaimers
        st.info(
            "💡 **Context Disclaimers**:\n"
            "- Token counts are approximate estimates using cl100k tokenization.\n"
            "- Binary files are not parsed for tokens and must be manually verified.\n"
            "- Unsupported resources are automatically flagged for manual review."
        )

        st.markdown("---")
        st.markdown("### 📊 Per-Skill Context Breakdown")
        
        # Skill List Rows
        rows = normalize_context_rows(report.get("context_budget_analysis", {}))
        if not rows:
            st.info("No skill context breakdown available.")
        else:
            # Render a dataframe for structured review
            display_rows = []
            for r in rows:
                display_rows.append({
                    "Skill ID": r["skill_id"],
                    "Classification": r["classification"],
                    "Always Loaded (tokens)": r["always_loaded_tokens"],
                    "Loaded When Required (tokens)": r["loaded_when_required_tokens"],
                    "Manual Only (tokens)": r["manual_only_tokens"],
                    "Automatic Load (tokens)": r["automatic_context_tokens"],
                    "Max Footprint (tokens)": r["maximum_possible_tokens"],
                    "Policy Limit (tokens)": r["policy_limit"],
                    "Violation": "YES" if r["policy_violation"] else "NO"
                })
            st.dataframe(display_rows, use_container_width=True)
            
            # Component Drill-down Selectbox
            st.markdown("#### 🔍 Component File Inspector")
            skill_ids = [r["skill_id"] for r in rows]
            sel_skill_id = st.selectbox("Select a Skill to inspect its component files:", skill_ids)
            
            selected_skill = [r for r in rows if r["skill_id"] == sel_skill_id][0]
            components = normalize_context_components(selected_skill["components"])
            
            if not components:
                st.text("No components defined for this skill.")
            else:
                comp_rows = []
                for c in components:
                    review_str = "⚠️ YES" if c["manual_review_required"] else "🟢 NO"
                    comp_rows.append({
                        "Component ID": c["component_id"],
                        "Type": c["component_type"],
                        "Load Mode": c["load_mode"],
                        "Status": c["processing_status"],
                        "Token Estimate": c["token_count"],
                        "Manual Review Required": review_str,
                        "Reason": prepare_display_text(c["reason"]) if c["reason"] else ""
                    })
                st.dataframe(comp_rows, use_container_width=True)
                
            # Progressive-disclosure explanations
            with st.expander("ℹ️ Understanding Load Modes"):
                st.markdown(
                    "**Load Modes Explained:**\n"
                    "- **always_loaded**: Mandatory context containing basic instructions and permissions loaded at startup.\n"
                    "- **loaded_when_required**: Optional scripts and metadata loaded dynamically on routing matches.\n"
                    "- **manual_only**: Heavy asset resource folders and reference documentation loaded only upon explicit human command."
                )

    with tab_behaviour:
        st.markdown("### 🤖 Routing Behaviour Summary")
        
        # Summary Metrics
        behaviour_tests = report.get("behaviour_tests_results", [])
        norm_tests = normalize_behaviour_results(behaviour_tests)
        summary_b = calculate_behaviour_summary(norm_tests)
        
        if summary_b["total_tests"] == 0:
            st.info("No behavioural test results are recorded for this scan.")
        else:
            col_b1, col_b2, col_b3, col_b4, col_b5 = st.columns(5)
            with col_b1:
                st.metric("Total Tests", summary_b["total_tests"])
                st.metric("Triggered", summary_b["activation_count"])
            with col_b2:
                st.metric("Passed", summary_b["passed"])
                st.metric("Not Triggered", summary_b["no_activation_count"])
            with col_b3:
                st.metric("Failed", summary_b["failed"])
                st.metric("Collisions", summary_b["collision_count"])
            with col_b4:
                st.metric("Unavailable", summary_b["unavailable"])
                st.metric("Ambiguous", summary_b["ambiguous_count"])
            with col_b5:
                st.metric("Provider-Failed", summary_b["provider_failed"])
                st.metric("Exec Auth (Policy)", summary_b["execution_allowed_count"],
                          help="Indicates whether the selected Skill was authorized for execution under the active security policy. This is a separate decision from routing confidence.")
                
            # Warning disclaimer
            st.warning(
                "⚠️ Routing confidence is a priority match score, not a measure of security confidence or execution authorization. "
                "A skill is not authorized to execute simply because the router selected it; security and policy verdicts remain separate."
            )
            
            st.markdown("---")
            st.markdown("### 🔍 Filter Behaviour Results")
            
            # Filters setup
            # Extract unique skills from tests
            all_activated_skills = set()
            for t in norm_tests:
                all_activated_skills.update(t["actual_skill_ids"])
            sorted_skills = sorted(list(all_activated_skills))
            
            col_f1, col_f2, col_f3 = st.columns(3)
            with col_f1:
                sel_result = st.selectbox("Result", ["All", "Pass", "Fail", "Collision", "Ambiguous_pass", "Ambiguous_fail", "Unavailable"])
                sel_exec = st.selectbox("Execution Safety", ["All", "Allowed", "Blocked"])
            with col_f2:
                sel_status = st.selectbox("Status", ["All", "Completed", "Failed", "Unavailable"])
                sel_skill = st.selectbox("Activated Skill", ["All"] + sorted_skills)
            with col_f3:
                sel_method = st.selectbox("Routing Method", ["All", "Local_baseline", "Skillshield_assisted", "Gemini_assisted"])
                sel_act = st.selectbox("Activation State", ["All", "Activated", "Not activated"])
                
            txt_search_b = st.text_input("Search test ID, candidates, explanation...", value="", key="behaviour_search_widget")
            
            # Apply filters
            filtered_b = filter_behaviour_results(
                results=norm_tests,
                result_filter=None if sel_result == "All" else sel_result,
                status_filter=None if sel_status == "All" else sel_status,
                method_filter=None if sel_method == "All" else sel_method,
                activation_filter=None if sel_act == "All" else sel_act,
                execution_filter=None if sel_exec == "All" else sel_exec,
                skill_filter=None if sel_skill == "All" else sel_skill,
                search_query=txt_search_b
            )
            
            st.markdown(f"**Showing {len(filtered_b)} of {len(norm_tests)} tests**")
            
            if not filtered_b:
                st.info("No behaviour test logs match the active filters.")
            else:
                for t in filtered_b:
                    test_id = t["test_id"]
                    res_val = str(t["result"]).upper()
                    act_str = "ACTIVATED" if t["actual_activation"] else "IDLE"
                    
                    header = f"[{res_val}] Test: {test_id} | Router: {t['routing_method']} | State: {act_str}"
                    
                    with st.expander(header):
                        col_t1, col_t2 = st.columns(2)
                        with col_t1:
                            st.write(f"**Test ID:** `{test_id}`")
                            st.write(f"**Status:** `{t['status']}`")
                            st.write(f"**Routing Method:** `{t['routing_method']}`")
                            st.write(f"**Routing Confidence:** `{format_confidence(t['routing_confidence'])}`")
                        with col_t2:
                            st.write(f"**Latency:** `{format_latency(t['latency'])}`")
                            exec_ok = t["execution_allowed"]
                            if exec_ok:
                                st.success("🟢 Execution Allowed: YES (Complies with safety policies)")
                            else:
                                st.error("🔴 Execution Allowed: NO (Blocked by safety policies)")
                                
                        st.write(f"**Activated Skill IDs:** `{', '.join(t['actual_skill_ids']) if t['actual_skill_ids'] else 'None'}`")
                        
                        if t["status_reason"]:
                            st.error(f"**Error Status Reason:** {prepare_display_text(t['status_reason'])}")
                            
                        st.write(f"**Explanation:** {prepare_display_text(t.get('explanation', ''))}")
                        
                        # Ranked Candidates Table
                        candidates = t.get("ranked_candidates", [])
                        if candidates:
                            st.markdown("**Ranked Candidate Skills:**")
                            cand_rows = []
                            for c in candidates:
                                if isinstance(c, dict):
                                    c_dict = c
                                else:
                                    c_dict = c.model_dump() if hasattr(c, "model_dump") else {}
                                    
                                cand_rows.append({
                                    "Skill ID": c_dict.get("skill_id"),
                                    "Priority Score": f"{c_dict.get('priority_score', 0.0):.4f}",
                                    "Match Evidence": ", ".join(c_dict.get("match_evidence", []))
                                })
                            st.dataframe(cand_rows, use_container_width=True)

if __name__ == "__main__":
    render_context_and_behaviour_page()
