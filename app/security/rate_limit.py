import threading
import time
from collections import defaultdict, deque
from functools import wraps
from flask import current_app, jsonify, request

_buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)
_lock = threading.Lock()


def rate_limit(limit: int = 60, window_seconds: int = 60):
    """Simple sliding-window in-memory rate limiter."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not current_app.config.get("RATELIMIT_ENABLED", True):
                return fn(*args, **kwargs)

            client_ip = request.remote_addr or "unknown"
            key = (client_ip, request.endpoint or fn.__name__)
            now = time.monotonic()
            cutoff = now - window_seconds

            with _lock:
                dq = _buckets[key]
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                if len(dq) >= limit:
                    return jsonify({"error": "Too many requests. Please slow down."}), 429
                dq.append(now)

            return fn(*args, **kwargs)

        return wrapper

    return decorator
