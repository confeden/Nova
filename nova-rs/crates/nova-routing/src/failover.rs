use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_OPERA_FAKE_SNI: &str = "www.microsoft.com";

pub fn normalize_country(value: &str) -> &'static str {
    match value.trim().to_ascii_uppercase().as_str() {
        "AM" => "AM",
        "AS" => "AS",
        _ => "EU",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverState {
    pub desired_country: String,
    pub current_country: String,
    pub transport: String,
    pub full_proxy: String,
    pub direct_failures: u64,
    pub warp_failures: u64,
    pub retry_round: u32,
    pub next_desired_retry_ts: f64,
    pub direct_failure_limit: u64,
    pub warp_failure_limit: u64,
    pub retry_base_sec: f64,
    pub retry_max_sec: f64,
    pub allow_alternate: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailoverStepResult {
    pub state: FailoverState,
    pub decision: Value,
}

impl FailoverState {
    fn decision(&self, reason: &str) -> Value {
        json!({
            "country": self.current_country,
            "transport": self.transport,
            "full_proxy": if self.transport == "warp" { self.full_proxy.as_str() } else { "" },
            "reason": reason,
        })
    }

    fn desired_retry_due(&self, now: f64) -> bool {
        self.current_country != self.desired_country
            && self.next_desired_retry_ts != 0.0
            && now >= self.next_desired_retry_ts
    }

    fn schedule_desired_retry(&mut self, now: f64) {
        let base = self.retry_base_sec.max(30.0);
        let max_sec = self.retry_max_sec.max(base);
        let shift = self.retry_round.min(6);
        let delay = (base * f64::from(1u32 << shift)).min(max_sec);
        self.retry_round += 1;
        self.next_desired_retry_ts = now + delay;
    }

    pub fn begin_desired_retry(&mut self) -> Value {
        self.current_country = self.desired_country.clone();
        self.transport = "direct".to_owned();
        self.full_proxy.clear();
        self.direct_failures = 0;
        self.warp_failures = 0;
        self.next_desired_retry_ts = 0.0;
        self.decision("periodic-desired-retry")
    }

    fn switch_to_alternate(&mut self, now: f64, reason: &str) -> Value {
        if self.desired_country != "EU" {
            self.direct_failures = 0;
            self.warp_failures = 0;
            return self.decision("desired-am-retry");
        }
        if !self.allow_alternate {
            self.transport = "direct".to_owned();
            self.full_proxy.clear();
            self.direct_failures = 0;
            self.warp_failures = 0;
            return self.decision("desired-eu-retry");
        }
        self.current_country = "AM".to_owned();
        self.transport = "direct".to_owned();
        self.full_proxy.clear();
        self.direct_failures = 0;
        self.warp_failures = 0;
        self.schedule_desired_retry(now);
        self.decision(reason)
    }

    pub fn set_desired_country(&mut self, country: &str) -> Value {
        let norm = normalize_country(country).to_owned();
        self.desired_country = norm.clone();
        self.current_country = norm;
        self.transport = "direct".to_owned();
        self.full_proxy.clear();
        self.direct_failures = 0;
        self.warp_failures = 0;
        self.retry_round = 0;
        self.next_desired_retry_ts = 0.0;
        self.decision("desired-region")
    }

    pub fn record_success(&mut self, now: f64) {
        if self.current_country == self.desired_country {
            self.direct_failures = 0;
            self.warp_failures = 0;
            self.retry_round = 0;
            self.next_desired_retry_ts = 0.0;
        } else if self.next_desired_retry_ts == 0.0 {
            self.schedule_desired_retry(now);
        }
    }

    pub fn next_after_failure(&mut self, now: f64, warp_usable: bool, warp_proxy: &str) -> Value {
        let warp_proxy = warp_proxy.trim();
        if self.current_country != self.desired_country {
            if self.desired_retry_due(now) {
                return self.begin_desired_retry();
            }
            if self.next_desired_retry_ts == 0.0 {
                self.schedule_desired_retry(now);
            }
            return self.decision("alternate-retry");
        }

        if self.transport == "warp" {
            if !warp_usable || warp_proxy.is_empty() {
                return self.switch_to_alternate(now, "desired-warp-unavailable");
            }
            self.full_proxy = warp_proxy.to_owned();
            self.warp_failures += 1;
            if self.warp_failures < self.warp_failure_limit.max(1) {
                return self.decision("desired-warp-retry");
            }
            return self.switch_to_alternate(now, "desired-warp-failed");
        }

        self.direct_failures += 1;
        if self.direct_failures < self.direct_failure_limit.max(1) {
            return self.decision("desired-direct-retry");
        }

        if self.desired_country == "EU" && warp_usable && !warp_proxy.is_empty() {
            self.transport = "warp".to_owned();
            self.full_proxy = warp_proxy.to_owned();
            self.warp_failures = 0;
            return self.decision("desired-eu-over-warp");
        }

        self.switch_to_alternate(now, "desired-direct-failed")
    }

    pub fn set_allow_alternate(&mut self, allowed: bool) -> Value {
        self.allow_alternate = allowed;
        if !self.allow_alternate && self.current_country != self.desired_country {
            return self.begin_desired_retry();
        }
        self.decision("alternate-policy")
    }
}

pub fn step(action: &str, mut state: FailoverState, req: &Value) -> Result<FailoverStepResult, String> {
    let now = req.get("now").and_then(Value::as_f64).unwrap_or(0.0);
    let decision = match action {
        "set_desired_country" => {
            let country = req.get("country").and_then(Value::as_str).unwrap_or("EU");
            state.set_desired_country(country)
        }
        "record_success" => {
            state.record_success(now);
            state.decision("")
        }
        "next_after_failure" => {
            let warp_usable = req.get("warp_usable").and_then(Value::as_bool).unwrap_or(false);
            let warp_proxy = req.get("warp_proxy").and_then(Value::as_str).unwrap_or("");
            state.next_after_failure(now, warp_usable, warp_proxy)
        }
        "begin_desired_retry" => state.begin_desired_retry(),
        "set_allow_alternate" => {
            let allowed = req.get("allowed").and_then(Value::as_bool).unwrap_or(true);
            state.set_allow_alternate(allowed)
        }
        other => return Err(format!("unknown failover action: {other}")),
    };
    Ok(FailoverStepResult { state, decision })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eu_fails_to_warp_then_am_when_allowed() {
        let mut s = FailoverState {
            desired_country: "EU".into(),
            current_country: "EU".into(),
            transport: "direct".into(),
            full_proxy: String::new(),
            direct_failures: 0,
            warp_failures: 0,
            retry_round: 0,
            next_desired_retry_ts: 0.0,
            direct_failure_limit: 2,
            warp_failure_limit: 2,
            retry_base_sec: 300.0,
            retry_max_sec: 1800.0,
            allow_alternate: true,
        };
        let d1 = s.next_after_failure(10.0, true, "socks5://127.0.0.1:1370");
        assert_eq!(d1["reason"], "desired-direct-retry");
        let d2 = s.next_after_failure(20.0, true, "socks5://127.0.0.1:1370");
        assert_eq!(d2["reason"], "desired-eu-over-warp");
        assert_eq!(d2["transport"], "warp");
        let _ = s.next_after_failure(30.0, true, "socks5://127.0.0.1:1370");
        let d4 = s.next_after_failure(40.0, true, "socks5://127.0.0.1:1370");
        assert_eq!(d4["reason"], "desired-warp-failed");
        assert_eq!(d4["country"], "AM");
    }
}
