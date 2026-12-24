use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const OK_TTL_SEC: f64 = 6.0 * 3600.0;
pub const BAD_TTL_SEC: f64 = 2.0 * 3600.0;
pub const CONFIRM_GAP_SEC: f64 = 30.0;
pub const RETRY_BAD_GAP_SEC: f64 = 60.0;
pub const BAD_BACKOFF_SEC: [f64; 4] = [1200.0, 2400.0, 4800.0, 7200.0];
pub const DEFER_SEC: f64 = 1800.0;
pub const MAX_ENTRIES: usize = 1200;
pub const MAX_PAC_HOSTS: usize = 600;

pub const DIRECT_OK: &str = "direct_ok";
pub const DIRECT_BAD: &str = "direct_bad";
pub const UNKNOWN: &str = "unknown";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerdictEntry {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub at: f64,
    #[serde(default)]
    pub next: f64,
    #[serde(default)]
    pub streak_ok: u64,
    #[serde(default)]
    pub streak_bad: u64,
    #[serde(default)]
    pub why: String,
}

impl Default for VerdictEntry {
    fn default() -> Self {
        Self {
            state: String::new(),
            at: 0.0,
            next: 0.0,
            streak_ok: 0,
            streak_bad: 0,
            why: String::new(),
        }
    }
}

fn trim_why(s: &str) -> String {
    s.chars().take(24).collect()
}

pub fn clean_entry(val: &Value) -> VerdictEntry {
    let Some(obj) = val.as_object() else {
        return VerdictEntry::default();
    };
    let num = |k: &str| obj.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    let count = |k: &str| {
        obj.get(k)
            .and_then(|v| v.as_u64().or_else(|| v.as_i64().map(|n| n.max(0) as u64)))
            .unwrap_or(0)
    };
    let raw_state = obj.get("state").and_then(Value::as_str).unwrap_or("");
    let state = if raw_state == DIRECT_OK || raw_state == DIRECT_BAD {
        raw_state.to_owned()
    } else {
        String::new()
    };
    VerdictEntry {
        state,
        at: num("at"),
        next: num("next"),
        streak_ok: count("streak_ok"),
        streak_bad: count("streak_bad"),
        why: trim_why(obj.get("why").and_then(Value::as_str).unwrap_or("")),
    }
}

pub fn host_key(host: &str) -> String {
    let mut text = host.trim().to_ascii_lowercase();
    text = text.trim_matches('.').to_owned();
    if let Some(rest) = text.strip_prefix("www.") {
        text = rest.to_owned();
    }
    if text.is_empty()
        || text.contains('/')
        || text.contains(':')
        || text.contains(' ')
        || text.contains('*')
    {
        return String::new();
    }
    let no_dots: String = text.chars().filter(|c| *c != '.').collect();
    if !no_dots.is_empty() && no_dots.chars().all(|c| c.is_ascii_digit()) {
        return String::new();
    }
    if text.contains('.') { text } else { String::new() }
}

pub fn unsafe_direct_domains(domains: &[String], bad_hosts: &[String]) -> Vec<String> {
    let bad: Vec<String> = bad_hosts
        .iter()
        .map(|s| host_key(s))
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = HashSet::new();
    for domain in domains {
        let key = host_key(domain);
        if key.is_empty() {
            continue;
        }
        let dot_suffix = format!(".{key}");
        if bad.iter().any(|b| *b == key || b.ends_with(&dot_suffix)) {
            out.insert(key);
        }
    }
    let mut sorted: Vec<String> = out.into_iter().collect();
    sorted.sort();
    sorted
}

pub fn candidate_hosts(lists: &[Vec<String>]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for items in lists {
        for item in items {
            let key = host_key(item);
            if !key.is_empty() && seen.insert(key.clone()) {
                out.push(key);
            }
        }
    }
    out
}

pub fn entry_state(entry: Option<&VerdictEntry>, now: f64) -> &'static str {
    let Some(e) = entry else {
        return UNKNOWN;
    };
    if e.state.is_empty() {
        return UNKNOWN;
    }
    let ttl = if e.state == DIRECT_OK { OK_TTL_SEC } else { BAD_TTL_SEC };
    if now - e.at > ttl {
        return UNKNOWN;
    }
    if e.state == DIRECT_OK { DIRECT_OK } else { DIRECT_BAD }
}

pub fn bad_hosts(entries: &BTreeMap<String, VerdictEntry>, now: f64) -> Vec<String> {
    entries
        .iter()
        .filter(|(_, e)| entry_state(Some(e), now) == DIRECT_BAD)
        .map(|(h, _)| h.clone())
        .collect()
}

pub fn direct_ok_hosts(
    entries: &BTreeMap<String, VerdictEntry>,
    now: f64,
    limit: usize,
) -> Vec<String> {
    let mut rows: Vec<(f64, String)> = entries
        .iter()
        .filter(|(_, e)| entry_state(Some(e), now) == DIRECT_OK)
        .map(|(h, e)| (e.at, h.clone()))
        .collect();
    rows.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(Ordering::Equal)
            .then_with(|| b.1.cmp(&a.1))
    });
    let mut picked: Vec<String> = rows.into_iter().take(limit).map(|(_, h)| h).collect();
    picked.sort();
    picked
}

pub fn due_hosts(
    entries: &BTreeMap<String, VerdictEntry>,
    hosts: &[String],
    now: f64,
    limit: usize,
) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for raw in hosts {
        let host = host_key(raw);
        if host.is_empty() || !seen.insert(host.clone()) {
            continue;
        }
        let is_due = match entries.get(&host) {
            None => true,
            Some(e) => e.next <= now,
        };
        if is_due {
            ordered.push(host);
            if ordered.len() >= limit {
                break;
            }
        }
    }
    ordered
}

fn trim_entries(entries: &mut BTreeMap<String, VerdictEntry>) {
    if entries.len() <= MAX_ENTRIES {
        return;
    }
    let extra = entries.len() - MAX_ENTRIES;
    let mut by_age: Vec<(f64, String)> = entries.iter().map(|(h, e)| (e.at, h.clone())).collect();
    by_age.sort_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    for (_, host) in by_age.into_iter().take(extra) {
        entries.remove(&host);
    }
}

pub fn record_probe(
    entries: &mut BTreeMap<String, VerdictEntry>,
    host: &str,
    ok: bool,
    why: &str,
    now: f64,
) -> bool {
    let key = host_key(host);
    if key.is_empty() {
        return false;
    }
    let before = entry_state(entries.get(&key), now);
    let mut entry = entries.get(&key).cloned().unwrap_or_default();
    entry.why = trim_why(why);
    if ok {
        entry.streak_bad = 0;
        entry.streak_ok += 1;
        if entry.state == DIRECT_OK || entry.streak_ok >= 2 {
            entry.state = DIRECT_OK.to_owned();
            entry.at = now;
            entry.next = now + OK_TTL_SEC * 0.8;
        } else {
            entry.next = now + CONFIRM_GAP_SEC;
        }
    } else {
        entry.streak_ok = 0;
        entry.streak_bad += 1;
        if entry.state == DIRECT_BAD {
            entry.at = now;
            let step = (entry.streak_bad as usize).saturating_sub(1).min(BAD_BACKOFF_SEC.len() - 1);
            entry.next = now + BAD_BACKOFF_SEC[step];
        } else if entry.streak_bad >= 2 || entry.state != DIRECT_OK {
            entry.state = DIRECT_BAD.to_owned();
            entry.at = now;
            entry.next = now + BAD_BACKOFF_SEC[0];
        } else {
            entry.next = now + RETRY_BAD_GAP_SEC;
        }
    }
    let after = entry_state(Some(&entry), now);
    entries.insert(key, entry);
    trim_entries(entries);
    before != after
}

pub fn defer_probe(
    entries: &mut BTreeMap<String, VerdictEntry>,
    host: &str,
    seconds: f64,
    why: &str,
    now: f64,
) -> bool {
    let key = host_key(host);
    if key.is_empty() {
        return false;
    }
    let mut entry = entries.get(&key).cloned().unwrap_or_default();
    entry.next = now + seconds;
    entry.why = trim_why(why);
    entries.insert(key, entry);
    trim_entries(entries);
    true
}

pub fn clean_entries_map(raw: &Map<String, Value>) -> BTreeMap<String, VerdictEntry> {
    let mut out = BTreeMap::new();
    for (host, row) in raw {
        let key = host_key(host);
        if !key.is_empty() && row.is_object() {
            out.insert(key, clean_entry(row));
        }
    }
    out
}

pub fn verdict_batch_query(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "verdict_host_key" => Ok(json!(host_key(req.get("host").and_then(Value::as_str).unwrap_or("")))),
        "verdict_unsafe_direct_domains" => {
            let domains: Vec<String> = serde_json::from_value(req.get("domains").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?;
            let bad: Vec<String> = serde_json::from_value(req.get("bad_hosts").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?;
            Ok(json!(unsafe_direct_domains(&domains, &bad)))
        }
        "verdict_candidate_hosts" => {
            let lists: Vec<Vec<String>> = serde_json::from_value(req.get("lists").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?;
            Ok(json!(candidate_hosts(&lists)))
        }
        _ => Err(format!("unknown verdict op: {op}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_lifecycle_matches_contract() {
        assert_eq!(host_key("www.YouTube.com."), "youtube.com");
        assert_eq!(host_key("1.1.1.1"), "");
        assert_eq!(host_key("localhost"), "");

        let mut entries = BTreeMap::new();
        assert!(!record_probe(&mut entries, "example.com", true, "tls", 100.0));
        assert_eq!(entry_state(entries.get("example.com"), 100.0), UNKNOWN);
        assert!(record_probe(&mut entries, "example.com", true, "tls", 131.0));
        assert_eq!(entry_state(entries.get("example.com"), 131.0), DIRECT_OK);

        // One failure against direct_ok does not immediately demote
        assert!(!record_probe(&mut entries, "example.com", false, "rst", 200.0));
        assert_eq!(entry_state(entries.get("example.com"), 200.0), DIRECT_OK);
        assert!(record_probe(&mut entries, "example.com", false, "rst", 261.0));
        assert_eq!(entry_state(entries.get("example.com"), 261.0), DIRECT_BAD);
    }
}
