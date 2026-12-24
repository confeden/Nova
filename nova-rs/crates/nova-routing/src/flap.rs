use serde::Serialize;

pub const WARP_PENALTY_THRESHOLD: usize = 3;
pub const WARP_PENALTY_WINDOW_SEC: f64 = 600.0;
pub const WARP_PENALTY_SEC: f64 = 900.0;

#[derive(Debug, Clone, Serialize)]
pub struct PenaltyResult {
    pub benched_now: bool,
    pub downs: Vec<f64>,
    pub until: f64,
}

pub fn hold_route(
    max_bad_probes: i64,
    window_sec: f64,
    was_usable: bool,
    now: f64,
    last_good_ts: f64,
    bad_streak: i64,
    transitioning: bool,
) -> bool {
    if !was_usable || last_good_ts == 0.0 {
        return false;
    }
    if (now - last_good_ts) >= window_sec {
        return false;
    }
    if transitioning {
        return true;
    }
    bad_streak < max_bad_probes
}

pub fn penalty_note_down(
    downs: &[f64],
    mut until: f64,
    threshold: usize,
    window_sec: f64,
    penalty_sec: f64,
    now: f64,
) -> PenaltyResult {
    let mut kept: Vec<f64> = downs
        .iter()
        .copied()
        .filter(|t| now - *t < window_sec)
        .collect();
    kept.push(now);
    let mut benched_now = false;
    if kept.len() >= threshold.max(1) && now >= until {
        until = now + penalty_sec;
        benched_now = true;
    }
    PenaltyResult {
        benched_now,
        downs: kept,
        until,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_and_penalty_rules_match_contract() {
        assert!(!hold_route(5, 12.0, false, 100.0, 99.0, 0, false));
        assert!(hold_route(5, 12.0, true, 105.0, 100.0, 4, false));
        assert!(!hold_route(5, 12.0, true, 105.0, 100.0, 5, false));
        assert!(hold_route(5, 12.0, true, 105.0, 100.0, 9, true));
        assert!(!hold_route(5, 12.0, true, 112.0, 100.0, 1, true));

        let r1 = penalty_note_down(&[], 0.0, 3, 600.0, 900.0, 100.0);
        assert!(!r1.benched_now);
        let r2 = penalty_note_down(&r1.downs, r1.until, 3, 600.0, 900.0, 200.0);
        assert!(!r2.benched_now);
        let r3 = penalty_note_down(&r2.downs, r2.until, 3, 600.0, 900.0, 300.0);
        assert!(r3.benched_now);
        assert_eq!(r3.until, 1200.0);
    }
}
