# core/limiter.py — Thread-Safe Token-Bucket Rate Limiter & Automatic IP Jail

from dataclasses import dataclass
import math
import threading
import time


@dataclass
class LimitDecision:
    allowed: bool
    status_code: int = 200
    rule_id: str = "ALLOW"
    category: str = "NONE"
    severity: str = "INFO"
    retry_after: int = 0
    strikes: int = 0
    newly_jailed: bool = False


class RateLimiter:
    def __init__(
        self,
        burst: int = 10,
        refill_per_sec: float = 0.5,
        strike_window_sec: int = 60,
        jail_threshold: int = 4,
        jail_duration_sec: int = 30,
    ):
        self.burst = float(burst)
        self.refill_per_sec = float(refill_per_sec)
        self.strike_window_sec = float(strike_window_sec)
        self.jail_threshold = int(jail_threshold)
        self.jail_duration_sec = int(jail_duration_sec)

        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}
        self._strikes: dict[str, list[float]] = {}
        self._jailed_until: dict[str, float] = {}

    def _record_strike_unlocked(self, ip: str, now: float) -> tuple[int, bool]:
        """Record a security strike and auto-jail the IP if threshold is reached."""
        recent = [
            ts for ts in self._strikes.get(ip, [])
            if (now - ts) <= self.strike_window_sec
        ]
        recent.append(now)
        self._strikes[ip] = recent

        strike_count = len(recent)
        newly_jailed = False
        if strike_count >= self.jail_threshold:
            self._jailed_until[ip] = now + self.jail_duration_sec
            self._strikes[ip] = []  # Reset strikes once jailed
            newly_jailed = True

        return strike_count, newly_jailed

    def record_strike(self, ip: str) -> tuple[int, bool]:
        """Public thread-safe hook for Stage 2 signature blocks to count toward IP Jail."""
        now = time.monotonic()
        with self._lock:
            return self._record_strike_unlocked(ip, now)

    def check_request(self, ip: str) -> LimitDecision:
        """Check IP jail status first, then enforce token-bucket rate limiting."""
        now = time.monotonic()
        with self._lock:
            # 1. Check active IP Jail
            jail_expiry = self._jailed_until.get(ip)
            if jail_expiry is not None:
                if now < jail_expiry:
                    remaining = max(1, math.ceil(jail_expiry - now))
                    return LimitDecision(
                        allowed=False,
                        status_code=403,
                        rule_id="WAF-801",
                        category="IP_JAILED",
                        severity="CRITICAL",
                        retry_after=remaining,
                    )
                # Sentence served — release IP and restore a fresh bucket
                del self._jailed_until[ip]
                self._buckets.pop(ip, None)

            # 2. Refill token bucket based on elapsed monotonic time
            tokens, last_ts = self._buckets.get(ip, (self.burst, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(self.burst, tokens + elapsed * self.refill_per_sec)

            # 3. Consume 1 token if available
            if tokens >= 1.0:
                self._buckets[ip] = (tokens - 1.0, now)
                return LimitDecision(allowed=True)

            # 4. Bucket empty — keep current tokens and issue a strike
            self._buckets[ip] = (tokens, now)
            strikes, newly_jailed = self._record_strike_unlocked(ip, now)

            if newly_jailed:
                return LimitDecision(
                    allowed=False,
                    status_code=403,
                    rule_id="WAF-801",
                    category="IP_JAILED",
                    severity="CRITICAL",
                    retry_after=self.jail_duration_sec,
                    strikes=strikes,
                    newly_jailed=True,
                )

            wait_sec = (
                max(1, math.ceil((1.0 - tokens) / self.refill_per_sec))
                if self.refill_per_sec > 0
                else 1
            )
            return LimitDecision(
                allowed=False,
                status_code=429,
                rule_id="WAF-701",
                category="RATE_LIMIT_EXCEEDED",
                severity="MEDIUM",
                retry_after=wait_sec,
                strikes=strikes,
            )