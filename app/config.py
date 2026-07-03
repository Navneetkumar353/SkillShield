import os
from pathlib import Path
from google import genai

# Directories
BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = BASE_DIR / "app"
DATA_DIR = BASE_DIR / "data"
SAMPLE_SKILLS_DIR = DATA_DIR / "sample_skills"
POLICIES_DIR = DATA_DIR / "policies"

def resolve_temp_dir() -> Path:
    """
    Resolves the temporary directory candidate.
    Checks:
    1. SKILLSHIELD_TEMP_DIR environment variable
    2. BASE_DIR / ".temp"
    3. tempfile.gettempdir() / "skillshield"
    
    Verifies actual writeability using a temporary write probe.
    Catches OSError only.
    Raises RuntimeError if no writable candidate exists.
    """
    import tempfile
    candidates = []
    env_dir = os.environ.get("SKILLSHIELD_TEMP_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(BASE_DIR / ".temp")
    candidates.append(Path(tempfile.gettempdir()) / "skillshield")
    
    for candidate in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            probe_file = candidate / f".write_probe_{os.getpid()}"
            probe_file.write_text("probe", encoding="utf-8")
            probe_file.unlink()
            return candidate.resolve()
        except OSError:
            continue
    raise RuntimeError("Configuration error: No writable temporary directory candidate exists.")

TEMP_DIR = resolve_temp_dir()

MAX_UPLOAD_SIZE_MB = 25
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024

# Risk scoring configuration weights
RISK_WEIGHTS = {
    "critical": 25,
    "high": 10,
    "medium": 4,
    "low": 1,
    "informational": 0
}

# Verdict Thresholds
VERDICT_THRESHOLDS = {
    "block_score": 70,
    "review_score_min": 25,
    "review_score_max": 69,
    "allow_score_max": 24
}

# Context budget defaults
DEFAULT_MAX_SKILL_TOKENS = 12000
DEFAULT_MAX_PACKAGE_TOKENS = 50000

# Gemini configuration
GEMINI_MODEL = "gemini-2.5-flash"

def _parse_max_calls() -> int:
    env_val = os.environ.get("SKILLSHIELD_MAX_PROVIDER_CALLS")
    if env_val is None:
        return 10  # safe default
    try:
        val = int(env_val)
        if 0 <= val <= 10:
            return val
    except ValueError:
        pass
    return 10  # fallback on safe default

SKILLSHIELD_MAX_PROVIDER_CALLS = _parse_max_calls()

def get_genai_client() -> genai.Client:
    """
    Initializes and returns the Google GenAI client.
    Expects GEMINI_API_KEY environment variable to be set.
    """
    from google.genai import types
    return genai.Client(
        http_options=types.HttpOptions(
            timeout=30000,  # 30,000 milliseconds (30 seconds)
            retry_options=types.HttpRetryOptions(attempts=1)
        )
    )
