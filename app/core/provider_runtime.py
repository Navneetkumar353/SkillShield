import time
import threading
from typing import Optional
import httpx
from google import genai
from google.genai import types
from google.genai.errors import APIError

class ProviderCallBudget:
    """
    Per-run thread-safe call budget counter to prevent excessive API invocations.
    Created once per scan/evaluation run and passed as an injected dependency.
    """
    def __init__(self, limit: int = 10):
        self.limit = limit
        self._count = 0
        self._lock = threading.Lock()
        self.retries = 0
        self.repairs = 0
        self.eligible_ops = 0
        self.completed_ops = 0
        self.skipped_filtering = 0
        self.skipped_budget = 0

    def consume(self):
        """
        Consumes one unit of the budget.
        Raises RuntimeError("budget_exhausted") if the limit is exceeded.
        """
        with self._lock:
            if self._count >= self.limit:
                raise RuntimeError("budget_exhausted")
            self._count += 1

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.limit - self._count)

    @property
    def consumed(self) -> int:
        with self._lock:
            return self._count

def init_genai_client() -> genai.Client:
    """
    Initializes a Google GenAI Client with client-level timeout and retries set to 1
    to disable hidden SDK-level retries.
    """
    return genai.Client(
        http_options=types.HttpOptions(
            timeout=30000,  # 30,000 milliseconds (30 seconds)
            retry_options=types.HttpRetryOptions(attempts=1)
        )
    )

def execute_gemini_request(
    client: genai.Client,
    model: str,
    prompt: str,
    budget: ProviderCallBudget,
    operation: str = "unspecified"
) -> str:
    """
    Executes a content generation call. Enforces call budget consumption,
    timeout checks, and selective manual retries for transient status codes.
    """
    allowlist = {"node_mismatch", "pair_analysis", "routing", "repair", "unspecified"}
    validated_op = operation if operation in allowlist else "unspecified"

    retries_allowed = 1
    last_error = None
    is_retry = False

    while retries_allowed >= 0:
        # Consume budget unit immediately prior to physical request
        budget.consume()
        
        # Emit exactly one provider-dispatch marker
        attempt_str = "retry" if is_retry else "primary"
        import sys
        sys.stdout.write(f"SKILLSHIELD_EVENT=provider_dispatch PROVIDER=gemini OPERATION={validated_op} ATTEMPT={attempt_str}\n")
        sys.stdout.flush()
        try:
            response = client.models.generate_content(
                model=model,
                contents=prompt
            )
            if not response.text:
                raise ValueError("Empty model output")
            return response.text
        except APIError as e:
            last_error = e
            # Normalize e.code safely
            code_val = int(e.code) if e.code is not None else 500
            
            # Structured exception check (transient: 429, 5xx)
            is_transient = (code_val == 429 or code_val >= 500)
            
            if is_transient and retries_allowed > 0:
                retries_allowed -= 1
                is_retry = True
                with budget._lock:
                    budget.retries += 1
                time.sleep(2)  # Backoff
                continue
                
            # Map permanent status codes (no retry)
            if code_val in [401, 403]:
                raise RuntimeError("invalid_key")
            elif code_val == 429:
                raise RuntimeError("quota_exhausted")
            elif code_val == 408:
                raise RuntimeError("timeout")
            else:
                raise RuntimeError("provider_failure")
        except (httpx.TimeoutException, httpx.ConnectError) as e:
            # Catch only verified transport and timeout exceptions for transient retry
            last_error = e
            if retries_allowed > 0:
                retries_allowed -= 1
                is_retry = True
                with budget._lock:
                    budget.retries += 1
                time.sleep(2)
                continue
            raise RuntimeError("timeout")
        except Exception as e:
            # Programming or validation errors: no retry, do not swallow
            raise e

    # Fallback raising
    raise RuntimeError("provider_failure")
