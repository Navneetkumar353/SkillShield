import streamlit as st
from app.ui.services.trust_service import TrustService

st.set_page_config(page_title="Evaluation and Trust", page_icon="🛡️", layout="wide")

st.title("🛡️ Evaluation & Trust Dashboard")
st.write("Verify the trust level, calibration metrics, and provenance records of routing decisions and evaluation baselines.")

# Load artifacts
cal_res = TrustService.load_allowlisted_artifact("calibration")
held_res = TrustService.verify_held_out_provenance()
live_res = TrustService.load_allowlisted_artifact("live_gemini")

# Status styles
status_styles = {
    "verified": {"color": "#2ecc71", "bg": "#d4edda", "border": "#c3e6cb", "icon": "✅"},
    "loaded_unattested": {"color": "#f39c12", "bg": "#fff3cd", "border": "#ffeeba", "icon": "⚠️"},
    "not_run": {"color": "#7f8c8d", "bg": "#e2e3e5", "border": "#d6d8db", "icon": "⚪"},
    "mismatch": {"color": "#e74c3c", "bg": "#f8d7da", "border": "#f5c6cb", "icon": "❌"},
    "malformed": {"color": "#c0392b", "bg": "#f8d7da", "border": "#f5c6cb", "icon": "🚨"},
    "unsupported_schema": {"color": "#95a5a6", "bg": "#f8d7da", "border": "#f5c6cb", "icon": "🔧"},
    "missing": {"color": "#7f8c8d", "bg": "#e2e3e5", "border": "#d6d8db", "icon": "❓"},
    "unavailable": {"color": "#7f8c8d", "bg": "#f1f2f6", "border": "#ced6e0", "icon": "🚫"}
}

def render_category_card(title: str, category_id: int, status: str, display_message: str):
    header_text = f"Category {category_id}: {title} — Status: {status.upper()} — {display_message}"
    if status == "verified":
        st.success(f"✅ {header_text}")
    elif status == "loaded_unattested":
        st.warning(f"⚠️ {header_text}")
    elif status == "not_run":
        st.info(f"⚪ {header_text}")
    elif status in ["mismatch", "malformed", "unsupported_schema"]:
        st.error(f"❌ {header_text}")
    else:
        st.info(f"🚫 {header_text}")

# 1. Evidence Categories Grid
st.header("🔑 Verification Evidence Categories")
render_category_card(
    title="Recorded Unit-Test Evidence",
    category_id=1,
    status="unavailable",
    display_message="UNAVAILABLE — NO MACHINE-READABLE TEST ATTESTATION"
)

render_category_card(
    title="Development Calibration Decoupled Result",
    category_id=2,
    status=cal_res.status,
    display_message=cal_res.display_message
)

render_category_card(
    title="Immutable Held-out Local Baseline Evidence",
    category_id=3,
    status=held_res.status,
    display_message=held_res.display_message
)

render_category_card(
    title="Offline Mock Routing Simulation",
    category_id=4,
    status="unavailable",
    display_message="UNAVAILABLE — NO RECORDED SIMULATION EVIDENCE"
)

render_category_card(
    title="Live Gemini Decoupled Production Runs",
    category_id=5,
    status=live_res.status,
    display_message=live_res.display_message
)

# 2. Metric details expanders (renders only projected data, no raw cases/prompts!)
st.header("📊 Calibrated Performance Metric Details")
st.info("Calibration and held-out metrics are from pre-computed local fixtures. They do not reflect live Gemini API production performance.")

# Calibration Result Details
if cal_res.status == "loaded_unattested" and cal_res.projected_data:
    with st.expander("📈 Category 2: Development Calibration — Unattested Local Result", expanded=False):
        d = cal_res.projected_data
        st.write(f"**Calibration File Version:** `{d.get('calibration_version')}`")
        st.write(f"**Timestamp:** `{d.get('timestamp')}`")
        st.write(f"**Score Formula Version:** `{d.get('score_formula_version')}`")
        st.write(f"**Normalization Version:** `{d.get('normalization_version')}`")
        
        st.write("**Calibration Weights:**")
        st.json(d.get("fixed_score_weights", {}))
        
        st.write("**Aggregate Metrics Before vs After Calibration:**")
        col_bef, col_aft = st.columns(2)
        with col_bef:
            st.write("**Before Calibration:**")
            st.json(d.get("before_metrics", {}))
        with col_aft:
            st.write("**After Calibration:**")
            st.json(d.get("after_metrics", {}))
            
        st.write("**All Evaluated Calibration Configurations:**")
        st.table(d.get("all_configurations_metrics", []))

# Held-out Result Details
if held_res.status == "verified" and held_res.projected_data:
    with st.expander("🔒 Category 3: Held-out Baseline — Immutably Attested", expanded=True):
        d = held_res.projected_data
        st.write(f"**Attestation Hash Verified:** `{held_res.sha256}`")
        st.write(f"**Evaluation Version:** `{d.get('evaluation_version')}`")
        st.write(f"**Timestamp:** `{d.get('timestamp')}`")
        st.write(f"**Evaluator Commit Hash:** `{d.get('evaluator_commit_hash')}`")
        
        st.write("**Frozen Router Calibration:**")
        st.json(d.get("frozen_configuration", {}))
        
        st.write("**Fixed scoring weights:**")
        st.json(d.get("fixed_scoring_weights", {}))
        
        st.write("**Core Routing Metrics:**")
        st.json(d.get("core_routing_metrics", {}))
        
        st.write("**Collision Metrics (Aggregate Only):**")
        st.json(d.get("collision_metrics", {}))
        
        st.write("**Category Case Counts:**")
        st.json(d.get("held_out_category_counts", {}))
        
        if held_res.limitations:
            st.warning("**Attestation Limitations / Notes:**")
            for lim in held_res.limitations:
                st.markdown(f"- {lim}")
                
elif held_res.status in ["mismatch", "malformed", "unsupported_schema"]:
    st.error(f"⚠️ Attestation provenance failed: {held_res.display_message}")

# Live Gemini details
if live_res.status == "loaded_unattested" and live_res.projected_data:
    with st.expander("⚡ Category 5: Live Gemini Performance Details", expanded=False):
        d = live_res.projected_data
        st.write(f"**Evaluation Version:** `{d.get('evaluation_version')}`")
        st.write(f"**Timestamp:** `{d.get('timestamp')}`")
        st.write("**Live metrics:**")
        st.json(d.get("live_metrics", {}))
elif live_res.status == "not_run":
    st.caption("Live Gemini evaluation is not run in this session. The result above is from a pre-computed fixture.")
