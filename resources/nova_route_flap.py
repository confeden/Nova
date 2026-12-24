"""Route flap damping helpers backed by Rust `nova-routing` (`nova_native`)."""

import nova_native

__all__ = ["FlapHold", "WARP_HOLD", "OPERA_HOLD", "hold_route", "FlapPenalty", "WARP_PENALTY_SETTINGS"]


class FlapHold:
    """Tolerance thresholds before withdrawing an active route from PAC."""

    __slots__ = ("max_bad_probes", "window_sec")

    def __init__(self, max_bad_probes, window_sec):
        self.max_bad_probes = int(max_bad_probes)
        self.window_sec = float(window_sec)


WARP_HOLD = FlapHold(5, 12.0)
OPERA_HOLD = FlapHold(4, 20.0)


def hold_route(hold, was_usable, now, last_good_ts, bad_streak, transitioning=False):
    """Return True if the failing route should remain in PAC during a short glitch."""
    return bool(nova_native.call("flap_hold_route", {
        "max_bad_probes": int(hold.max_bad_probes),
        "window_sec": float(hold.window_sec),
        "was_usable": bool(was_usable),
        "now": float(now),
        "last_good_ts": float(last_good_ts or 0.0),
        "bad_streak": int(bad_streak),
        "transitioning": bool(transitioning),
    }))


class FlapPenalty:
    """Temporary benching for repeatedly flapping routes."""

    __slots__ = ("threshold", "window_sec", "penalty_sec", "_downs", "_until")

    def __init__(self, threshold=3, window_sec=600.0, penalty_sec=900.0):
        self.threshold = int(threshold)
        self.window_sec = float(window_sec)
        self.penalty_sec = float(penalty_sec)
        self._downs = []
        self._until = 0.0

    def note_down(self, now):
        """Record a route removal; return True if this event benched the route."""
        res = nova_native.call("flap_penalty_note_down", {
            "downs": self._downs,
            "until": self._until,
            "threshold": self.threshold,
            "window_sec": self.window_sec,
            "penalty_sec": self.penalty_sec,
            "now": float(now),
        })
        self._downs = list(res.get("downs") or ())
        self._until = float(res.get("until") or 0.0)
        return bool(res.get("benched_now"))

    def benched(self, now):
        return float(now) < self._until

    def until(self):
        return self._until

    def forgive(self):
        self._downs = []
        self._until = 0.0


WARP_PENALTY_SETTINGS = (3, 600.0, 900.0)
