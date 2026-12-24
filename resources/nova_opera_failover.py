"""Opera region/transport recovery state machine backed by Rust `nova-routing` (`nova_native`)."""

from dataclasses import dataclass

import nova_native


def _normalize_country(value):
    country = str(value or "EU").strip().upper()
    return country if country in {"EU", "AM", "AS"} else "EU"


@dataclass(frozen=True)
class OperaFailoverDecision:
    country: str
    transport: str = "direct"
    full_proxy: str = ""
    reason: str = ""


class OperaFailoverController:
    """State machine for Opera region/transport recovery delegating transitions to Rust."""

    def __init__(
        self,
        desired_country="EU",
        direct_failure_limit=3,
        warp_failure_limit=2,
        retry_base_sec=300.0,
        retry_max_sec=1800.0,
        allow_alternate=True,
    ):
        self.direct_failure_limit = max(1, int(direct_failure_limit))
        self.warp_failure_limit = max(1, int(warp_failure_limit))
        self.retry_base_sec = max(30.0, float(retry_base_sec))
        self.retry_max_sec = max(self.retry_base_sec, float(retry_max_sec))
        self.allow_alternate = bool(allow_alternate)
        self.desired_country = "EU"
        self.current_country = "EU"
        self.transport = "direct"
        self.full_proxy = ""
        self.direct_failures = 0
        self.warp_failures = 0
        self.retry_round = 0
        self.next_desired_retry_ts = 0.0
        self.set_desired_country(desired_country)

    def _state_dict(self):
        return {
            "desired_country": self.desired_country,
            "current_country": self.current_country,
            "transport": self.transport,
            "full_proxy": self.full_proxy,
            "direct_failures": self.direct_failures,
            "warp_failures": self.warp_failures,
            "retry_round": self.retry_round,
            "next_desired_retry_ts": self.next_desired_retry_ts,
            "direct_failure_limit": self.direct_failure_limit,
            "warp_failure_limit": self.warp_failure_limit,
            "retry_base_sec": self.retry_base_sec,
            "retry_max_sec": self.retry_max_sec,
            "allow_alternate": self.allow_alternate,
        }

    def _apply_step(self, action, **extra):
        payload = {"action": action, "state": self._state_dict()}
        payload.update(extra)
        res = nova_native.call("opera_failover_step", payload)
        st = res["state"]
        self.desired_country = st["desired_country"]
        self.current_country = st["current_country"]
        self.transport = st["transport"]
        self.full_proxy = st["full_proxy"]
        self.direct_failures = int(st["direct_failures"])
        self.warp_failures = int(st["warp_failures"])
        self.retry_round = int(st["retry_round"])
        self.next_desired_retry_ts = float(st["next_desired_retry_ts"])
        self.allow_alternate = bool(st["allow_alternate"])
        d = res["decision"]
        return OperaFailoverDecision(
            country=d["country"],
            transport=d["transport"],
            full_proxy=d["full_proxy"],
            reason=d["reason"],
        )

    def current_decision(self, reason=""):
        return OperaFailoverDecision(
            country=self.current_country,
            transport=self.transport,
            full_proxy=self.full_proxy if self.transport == "warp" else "",
            reason=str(reason or ""),
        )

    def set_desired_country(self, country):
        return self._apply_step("set_desired_country", country=str(country or "EU"))

    def record_success(self, now):
        self._apply_step("record_success", now=float(now))

    def next_after_failure(self, now, warp_usable=False, warp_proxy=""):
        return self._apply_step(
            "next_after_failure",
            now=float(now),
            warp_usable=bool(warp_usable),
            warp_proxy=str(warp_proxy or ""),
        )

    def desired_retry_due(self, now):
        return bool(
            self.current_country != self.desired_country
            and self.next_desired_retry_ts
            and float(now) >= self.next_desired_retry_ts
        )

    def begin_desired_retry(self):
        return self._apply_step("begin_desired_retry")

    def runtime_label(self):
        region = "US" if self.current_country == "AM" else self.current_country
        return f"{region}/WARP" if self.transport == "warp" else region

    def set_allow_alternate(self, allowed):
        """Allow or forbid the EU -> AM fallback; forbidding it while on AM returns to EU at once."""
        return self._apply_step("set_allow_alternate", allowed=bool(allowed))


def build_full_dial_proxy_args(proxy):
    proxy = str(proxy or "").strip()
    return ["-proxy", proxy] if proxy else []


DEFAULT_OPERA_FAKE_SNI = "www.microsoft.com"


def build_fake_sni_args(domain=None):
    domain = DEFAULT_OPERA_FAKE_SNI if domain is None else str(domain or "").strip()
    return ["-fake-SNI", domain] if domain else []
