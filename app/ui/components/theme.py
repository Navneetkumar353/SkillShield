# app/ui/components/theme.py

# Security-neutral primary colour for regular buttons and navigation UI
PRIMARY_COLOR = "#00b4d8"

# Verdict and status colour mappings (semantic significance)
COLOR_ALLOW = "#2ecc71"      # Green for ALLOW / VERIFIED
COLOR_REVIEW = "#f39c12"     # Amber for REVIEW / UNATTESTED / WARNING
COLOR_BLOCK = "#e74c3c"      # Red for BLOCK / MISMATCH / ERROR
COLOR_NEUTRAL = "#95a5a6"    # Grey for unknown / not run / unavailable

# Background styling for comparison verdict cards to support light/dark modes
VERDICT_CARD_BG = "rgba(149, 165, 166, 0.1)"

# User-facing labels and styles for backend provider status states
PROVIDER_STATUS_LABELS = {
    "available": {"label": "Available — last semantic scan succeeded", "icon": "🟢", "color": COLOR_ALLOW},
    "configured_disabled": {"label": "Configured — semantic analysis OFF", "icon": "🟡", "color": COLOR_REVIEW},
    "configured_ready": {"label": "Configured — ready", "icon": "🟡", "color": COLOR_REVIEW},
    "not_configured": {"label": "Not configured", "icon": "⚪", "color": COLOR_NEUTRAL},
    "quota_exhausted": {"label": "Provider quota exhausted", "icon": "🟡", "color": COLOR_REVIEW},
    "budget_exhausted": {"label": "Scan call budget exhausted", "icon": "⚠️", "color": COLOR_REVIEW},
    "timeout": {"label": "Provider request timed out", "icon": "⏳", "color": COLOR_REVIEW},
    "invalid_key": {"label": "Provider authentication failed", "icon": "🔑", "color": COLOR_REVIEW},
    "malformed_response": {"label": "Provider response could not be validated", "icon": "⚠️", "color": COLOR_REVIEW},
    "provider_failure": {"label": "Provider temporarily unavailable", "icon": "⚠️", "color": COLOR_REVIEW},
    "failed": {"label": "Provider temporarily unavailable", "icon": "⚠️", "color": COLOR_REVIEW},
    "unavailable": {"label": "Not configured", "icon": "⚪", "color": COLOR_NEUTRAL},
}
