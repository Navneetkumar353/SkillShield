import os
import hashlib
import streamlit as st

def get_initial_provider_status() -> str:
    """
    Checks the environment to determine initial provider configuration status
    without performing any network calls.
    """
    if os.environ.get("GEMINI_API_KEY"):
        return "configured_disabled"
    return "not_configured"

def init_session_state():
    """
    Initializes all default session state variables if they are not already set.
    """
    initial_provider = get_initial_provider_status()

    defaults = {
        "scan_status": "idle",
        "scan_error": None,
        "scan_sig": None,
        "scan_report": None,
        "scan_view": None,
        "selected_policy": None,
        "semantic_enabled": False,
        "fast_mode": False,
        "semantic_provider_status": initial_provider,
        "gemini_router_status": initial_provider,
        "local_router_status": "available",
        "uploaded_filename": None,
        "selected_skill_id": None,
        "selected_graph_node": None,
        "finding_filters": {
            "detector_type": "All",
            "severity": "All",
            "status": "All"
        },
        "comparison_status": "idle",
        "comparison_error": None,
        "comparison_result": None,
        "explicit_scan_submitted": False,
        "last_executed_scan_signature": None,
        "last_scan_report": None,
        "selected_budget": 1
    }

    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

def compute_scan_sig(
    uploaded_bytes: bytes,
    policy_name: str,
    semantic_enabled: bool,
    fast_mode: bool,
    selected_budget: int = 1
) -> str:
    """
    Generates a deterministic SHA-256 signature for a specific scan configuration.
    """
    from app.config import GEMINI_MODEL, SKILLSHIELD_MAX_PROVIDER_CALLS
    hasher = hashlib.sha256()

    # Hash bytes
    if uploaded_bytes:
        hasher.update(uploaded_bytes)
    else:
        hasher.update(b"")

    # Hash configuration inputs
    hasher.update(str(policy_name).encode('utf-8'))
    hasher.update(str(semantic_enabled).encode('utf-8'))
    hasher.update(str(fast_mode).encode('utf-8'))
    hasher.update(str(selected_budget).encode('utf-8'))
    hasher.update(str(GEMINI_MODEL).encode('utf-8'))

    # Read environment variable dynamically to ensure test and runtime overrides are hashed
    limit_val = os.environ.get("SKILLSHIELD_MAX_PROVIDER_CALLS", str(SKILLSHIELD_MAX_PROVIDER_CALLS))
    hasher.update(str(limit_val).encode('utf-8'))

    return hasher.hexdigest()

def check_sig_invalidation(new_sig: str):
    """
    Compares the newly computed signature with the stored signature.
    If they differ, clears stale scan results.
    """
    init_session_state()
    if st.session_state.scan_sig != new_sig:
        st.session_state["scan_report"] = None
        st.session_state["scan_view"] = None
        st.session_state["scan_status"] = "idle"
        st.session_state["scan_error"] = None
        st.session_state["scan_sig"] = new_sig
        st.session_state["explicit_scan_submitted"] = False
