use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::slots::{
    GROUP_CLOUDFLARE, GROUP_CUSTOM, GROUP_MASQUE, GROUP_PROTON, GROUP_VLESS,
    NOVA_LIST_SUBSCRIPTION, OPERA_REGIONS, normalize_country, normalize_opera_region,
    normalize_proton_port, normalize_tor_entry, proton_country_of,
};

pub const GROUPS: &[&str] = &[
    GROUP_PROTON,
    GROUP_CLOUDFLARE,
    GROUP_MASQUE,
    GROUP_VLESS,
    GROUP_CUSTOM,
];
pub const AUTO_MODE_ORDER: &[&str] = &["proton", "nova", "warp", "masque", "opera", "tor"];
pub const AUTO_GENERATED_LEAD_LIMIT: usize = 12;
pub const AUTO_PROTON_LIMIT: usize = 10;
pub const DEFAULT_RECOVERY_BUDGET: usize = 4;
pub const PROTON_FAILURE_MEMORY_SEC: f64 = 6.0 * 3600.0;
pub const PROTON_PROBE_MEMORY_SEC: f64 = 6.0 * 3600.0;
pub const PROTON_ISSUE_MEMORY_SEC: f64 = 3.0 * 24.0 * 3600.0;
pub const PROTON_UNKNOWN_DISTANCE_MS: i64 = 9999;
pub const VLESS_MEMORY_SEC: f64 = 24.0 * 3600.0;
pub const AUTO_MASQUE_FAILURE_LIMIT: i64 = 2;
pub const AUTO_MASQUE_LOCKOUT_SEC: f64 = 20.0 * 60.0;
pub const MASQUE_DEFAULT_PORTS: &[u16] = &[443, 8443, 4443, 500, 1701, 4500, 8095];
pub const CLOUDFLARE_WARP_PEER_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

const MASQUE_SIBLINGS_V4: &[&str] = &["162.159.198.1", "162.159.198.2"];
const MASQUE_SIBLINGS_V6: &[&str] = &["2606:4700:103::1", "2606:4700:103::2"];

const ISSUE_NO_INTERFACE: &str = "Нет секции [Interface]";
const ISSUE_NO_PEER: &str = "Нет секции [Peer]";
const ISSUE_NO_PRIVATE_KEY: &str = "Нет PrivateKey";
const ISSUE_BAD_PRIVATE_KEY: &str = "PrivateKey не 32 байта";
const ISSUE_NO_PEER_PUBLIC_KEY: &str = "Нет PublicKey пира";
const ISSUE_BAD_PEER_PUBLIC_KEY: &str = "PublicKey пира не 32 байта";
const ISSUE_NO_ENDPOINT: &str = "Нет Endpoint";
const ISSUE_ENDPOINT_NO_PORT: &str = "Endpoint без порта";
const ISSUE_NO_ADDRESS: &str = "Нет Address";
const WARNING_AWG3: &str = "параметры AWG 3.x не поддерживаются ядром — сервер может не принять рукопожатие";

const AWG3_KEYS: &[&str] = &[
    "headerprotectionkey",
    "contentpaddingaddition",
    "rekeyaftertime",
    "rekeytimeout",
    "rejectaftertime",
    "keepalivetimeout",
    "maxhandshakeattempts",
    "randomtrailers",
    "disablecookies",
];

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let s = input.trim();
    if s.is_empty() || s.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = i == (bytes.len() / 4) - 1;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                if (b & 0x0f) != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
            }
            (c3, b'=') if is_last => {
                let c = val(c3)?;
                if (c & 0x03) != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c3, c4) => {
                let c = val(c3)?;
                let d = val(c4)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn is_wg_key(value: &str) -> bool {
    decode_base64_std(value).is_some_and(|b| b.len() == 32)
}

fn strip_inline_comment(value: &str) -> String {
    let chars: Vec<(usize, char)> = value.char_indices().collect();
    for i in 1..chars.len() {
        let (_, prev) = chars[i - 1];
        let (idx, ch) = chars[i];
        if prev.is_whitespace() && (ch == '#' || ch == ';') {
            return value[..idx].trim().to_owned();
        }
    }
    value.trim().to_owned()
}

pub fn split_endpoint(value: &str) -> Option<(String, u16)> {
    let text = strip_inline_comment(value);
    if text.starts_with('[') {
        let (host, rest) = text[1..].split_once("]:")?;
        if host.is_empty() || host.contains(char::is_whitespace) || rest.is_empty() || rest.len() > 5 {
            return None;
        }
        let port: u16 = rest.parse().ok()?;
        return (port >= 1).then(|| (host.to_owned(), port));
    }
    let (host, port_s) = text.split_once(':')?;
    if port_s.contains(':') || port_s.is_empty() || port_s.len() > 5 || !port_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h = host.trim();
    if h.is_empty() || h.contains(char::is_whitespace) {
        return None;
    }
    let port: u16 = port_s.parse().ok()?;
    (port >= 1).then(|| (h.to_owned(), port))
}

fn is_awg_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "jc" | "jmin"
            | "jmax"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "i1"
            | "i2"
            | "i3"
            | "i4"
            | "i5"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedAwgConf {
    pub interface: BTreeMap<String, String>,
    pub peer: BTreeMap<String, String>,
    pub awg_lines: Vec<String>,
}

pub fn parse_awg_conf(text: &str) -> ParsedAwgConf {
    let mut interface = BTreeMap::new();
    let mut peer = BTreeMap::new();
    let mut awg_lines = Vec::new();
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut section = String::new();
    for line in normalized.split('\n') {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with(';') {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            section = stripped[1..stripped.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let value = v.trim().to_owned();
        let key_low = key.to_ascii_lowercase();
        if section == "interface" {
            interface.insert(key_low, value.clone());
            if is_awg_key(key) {
                awg_lines.push(format!("{key} = {value}"));
            }
        } else if section == "peer" {
            peer.insert(key_low, value);
        }
    }
    ParsedAwgConf {
        interface,
        peer,
        awg_lines,
    }
}

pub fn awg_identity_key(parsed: &ParsedAwgConf, path_or_name: &str) -> String {
    if let Some(k) = parsed.interface.get("privatekey").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return k.to_owned();
    }
    if let Some(a) = parsed.interface.get("address").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return a.to_owned();
    }
    path_or_name
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_owned()
}

pub fn validate_awg_conf(text: &str) -> Vec<String> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let parsed = parse_awg_conf(&normalized);
    let mut sections = HashSet::new();
    let mut has_awg3 = false;
    for line in normalized.split('\n') {
        let stripped = line.trim();
        if stripped.starts_with('[') && stripped.ends_with(']') {
            sections.insert(stripped[1..stripped.len() - 1].trim().to_ascii_lowercase());
        } else if let Some((k, _)) = stripped.split_once('=') {
            if AWG3_KEYS.contains(&k.trim().to_ascii_lowercase().as_str()) {
                has_awg3 = true;
            }
        }
    }
    let mut issues = Vec::new();
    if !sections.contains("interface") {
        issues.push(ISSUE_NO_INTERFACE.to_owned());
    }
    if !sections.contains("peer") {
        issues.push(ISSUE_NO_PEER.to_owned());
    }
    let priv_key = strip_inline_comment(parsed.interface.get("privatekey").map(String::as_str).unwrap_or(""));
    if priv_key.is_empty() {
        issues.push(ISSUE_NO_PRIVATE_KEY.to_owned());
    } else if !is_wg_key(&priv_key) {
        issues.push(ISSUE_BAD_PRIVATE_KEY.to_owned());
    }
    let pub_key = strip_inline_comment(parsed.peer.get("publickey").map(String::as_str).unwrap_or(""));
    if pub_key.is_empty() {
        issues.push(ISSUE_NO_PEER_PUBLIC_KEY.to_owned());
    } else if !is_wg_key(&pub_key) {
        issues.push(ISSUE_BAD_PEER_PUBLIC_KEY.to_owned());
    }
    let endpoint = strip_inline_comment(parsed.peer.get("endpoint").map(String::as_str).unwrap_or(""));
    if endpoint.is_empty() {
        issues.push(ISSUE_NO_ENDPOINT.to_owned());
    } else if split_endpoint(&endpoint).is_none() {
        issues.push(ISSUE_ENDPOINT_NO_PORT.to_owned());
    }
    let address = strip_inline_comment(parsed.interface.get("address").map(String::as_str).unwrap_or(""));
    if address.is_empty() {
        issues.push(ISSUE_NO_ADDRESS.to_owned());
    }
    if has_awg3 {
        issues.push(WARNING_AWG3.to_owned());
    }
    issues
}

fn fingerprint_value(key: &str, value: &str) -> String {
    let clean = strip_inline_comment(value);
    let collapsed = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut normalized = String::with_capacity(collapsed.len());
    let parts: Vec<&str> = collapsed.split(',').collect();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            normalized.push_str(", ");
        }
        normalized.push_str(part.trim());
    }
    if key == "endpoint" {
        normalized.to_ascii_lowercase()
    } else {
        normalized
    }
}

pub fn awg_fingerprint(text: &str) -> String {
    let parsed = parse_awg_conf(text);
    let mut pairs = Vec::new();
    for (section, map) in [("interface", &parsed.interface), ("peer", &parsed.peer)] {
        for (key, value) in map {
            if key == "dns" || key == "mtu" {
                continue;
            }
            pairs.push(format!("{section}.{key}={}", fingerprint_value(key, value)));
        }
    }
    pairs.sort();
    sha256_hex(&format!("awg\n{}", pairs.join("\n")))
}

pub fn live_check_conflict(check_text: &str, live_text: &str, group: &str) -> &'static str {
    let check = parse_awg_conf(check_text);
    let check_key = strip_inline_comment(check.interface.get("privatekey").map(String::as_str).unwrap_or(""));
    if check_key.is_empty() {
        return "";
    }
    let live = parse_awg_conf(live_text);
    let live_key = strip_inline_comment(live.interface.get("privatekey").map(String::as_str).unwrap_or(""));
    if live_key != check_key {
        return "";
    }
    let check_peer = strip_inline_comment(check.peer.get("publickey").map(String::as_str).unwrap_or(""));
    if check_peer == CLOUDFLARE_WARP_PEER_KEY {
        return "";
    }
    if group == GROUP_PROTON {
        return "single_session";
    }
    let live_peer = strip_inline_comment(live.peer.get("publickey").map(String::as_str).unwrap_or(""));
    if !check_peer.is_empty() && check_peer == live_peer {
        return "same_peer";
    }
    "shared_key"
}

pub fn looks_like_masque_identity(obj: &Value) -> bool {
    let Some(map) = obj.as_object() else {
        return false;
    };
    if !map.contains_key("private_key") {
        return false;
    }
    [
        "endpoint_pub_key",
        "endpoint_v4",
        "endpoint_v6",
        "endpoint_v4_candidates",
        "endpoint_v6_candidates",
    ]
    .iter()
    .any(|k| map.contains_key(*k))
}

fn canonical_ip(value: &str, want_v4: bool) -> String {
    let Ok(ip) = value.trim().parse::<IpAddr>() else {
        return String::new();
    };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if ip.is_ipv4() == want_v4 {
        ip.to_string()
    } else {
        String::new()
    }
}

fn normalize_endpoint_host(raw: &str) -> String {
    let value = raw.trim();
    if value.is_empty() {
        return String::new();
    }
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            return rest[..idx].trim().to_owned();
        }
    }
    if value.matches(':').count() == 1 {
        if let Some((host, _)) = value.split_once(':') {
            return host.trim().trim_matches(&['[', ']'][..]).to_owned();
        }
    }
    if value.parse::<IpAddr>().is_ok() {
        return value.to_owned();
    }
    value.trim_matches(&['[', ']'][..]).to_owned()
}

fn normalize_tunnel_address(raw: &str) -> String {
    let value = raw.trim();
    if let Some((addr, bits)) = value.split_once('/') {
        if !addr.contains('%')
            && !bits.is_empty()
            && bits.len() <= 3
            && bits.bytes().all(|b| b.is_ascii_digit())
        {
            if let Ok(ip) = addr.parse::<IpAddr>() {
                let max_bits: u32 = if ip.is_ipv4() { 32 } else { 128 };
                if bits.parse::<u32>().is_ok_and(|b| b <= max_bits) {
                    return ip.to_string();
                }
            }
        }
        return value.to_owned();
    }
    value
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| value.to_owned())
}

fn push_masque_candidate(ordered: &mut Vec<String>, val: &str, want_v4: bool) {
    let host = normalize_endpoint_host(val);
    let norm = canonical_ip(&host, want_v4);
    if !norm.is_empty() && !ordered.contains(&norm) {
        ordered.push(norm);
    }
}

fn normalize_masque_candidates(primary: &str, candidates: Option<&Value>, want_v4: bool) -> Vec<String> {
    let mut ordered = Vec::new();
    push_masque_candidate(&mut ordered, primary, want_v4);
    if let Some(arr) = candidates.and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_masque_candidate(&mut ordered, s, want_v4);
            }
        }
    }
    let siblings = if want_v4 { MASQUE_SIBLINGS_V4 } else { MASQUE_SIBLINGS_V6 };
    if ordered.iter().any(|c| siblings.contains(&c.as_str())) {
        for sib in siblings {
            push_masque_candidate(&mut ordered, sib, want_v4);
        }
    }
    ordered
}

fn normalize_masque_ports(ports: Option<&Value>) -> Vec<u16> {
    let mut ordered = Vec::new();
    if let Some(arr) = ports.and_then(Value::as_array) {
        for item in arr {
            let val = match item {
                Value::Number(n) => {
                    if let Some(u) = n.as_u64() {
                        u as i64
                    } else if let Some(f) = n.as_f64() {
                        if f.fract() == 0.0 && f >= 0.0 && f <= 65535.0 {
                            f as i64
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
                Value::String(s) if s.trim().bytes().all(|b| b.is_ascii_digit()) => {
                    s.trim().parse::<i64>().unwrap_or(0)
                }
                _ => 0,
            };
            if (1..=65535).contains(&val) && !ordered.contains(&(val as u16)) {
                ordered.push(val as u16);
            }
        }
    }
    for &p in MASQUE_DEFAULT_PORTS {
        if !ordered.contains(&p) {
            ordered.push(p);
        }
    }
    ordered
}

pub fn normalize_masque_identity(obj: &Value) -> (Value, Vec<String>) {
    let Some(map) = obj.as_object() else {
        return (json!({}), vec!["JSON не похож на профиль MASQUE".to_owned()]);
    };
    let jstr = |k: &str| -> String {
        map.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned()
    };
    let private_key = jstr("private_key");
    let public_pem = jstr("endpoint_pub_key");
    let cands_v4 = normalize_masque_candidates(
        &normalize_endpoint_host(&jstr("endpoint_v4")),
        map.get("endpoint_v4_candidates"),
        true,
    );
    let cands_v6 = normalize_masque_candidates(
        &normalize_endpoint_host(&jstr("endpoint_v6")),
        map.get("endpoint_v6_candidates"),
        false,
    );
    let ep_v4 = cands_v4.first().cloned().unwrap_or_default();
    let ep_v6 = cands_v6.first().cloned().unwrap_or_default();
    let device_id = {
        let d = jstr("device_id");
        if d.is_empty() { jstr("id") } else { d }
    };

    let mut id = Map::new();
    id.insert("private_key".to_owned(), json!(private_key));
    if !ep_v4.is_empty() {
        id.insert("endpoint_v4".to_owned(), json!(ep_v4));
    }
    if !ep_v6.is_empty() {
        id.insert("endpoint_v6".to_owned(), json!(ep_v6));
    }
    if !cands_v4.is_empty() {
        id.insert("endpoint_v4_candidates".to_owned(), json!(cands_v4));
    }
    if !cands_v6.is_empty() {
        id.insert("endpoint_v6_candidates".to_owned(), json!(cands_v6));
    }
    id.insert("endpoint_pub_key".to_owned(), json!(public_pem));
    let ep_host = jstr("endpoint_host");
    if !ep_host.is_empty() {
        id.insert("endpoint_host".to_owned(), json!(ep_host));
    }
    let ipv4 = normalize_tunnel_address(&jstr("ipv4"));
    let ipv6 = normalize_tunnel_address(&jstr("ipv6"));
    id.insert("ipv4".to_owned(), json!(ipv4));
    id.insert("ipv6".to_owned(), json!(ipv6));
    id.insert("ports".to_owned(), json!(normalize_masque_ports(map.get("ports"))));
    let token = jstr("access_token");
    if !token.is_empty() {
        id.insert("access_token".to_owned(), json!(token));
    }
    if !device_id.is_empty() {
        id.insert("device_id".to_owned(), json!(device_id));
    }
    let lic = jstr("license");
    if !lic.is_empty() {
        id.insert("license".to_owned(), json!(lic));
    }
    if let Some(issued_at) = map.get("issued_at").and_then(Value::as_i64).filter(|&v| v > 0) {
        id.insert("issued_at".to_owned(), json!(issued_at));
    }
    let last_ep = jstr("last_endpoint");
    if !last_ep.is_empty() {
        id.insert("last_endpoint".to_owned(), json!(last_ep));
    }
    if let Some(lp) = map.get("last_port").and_then(Value::as_i64).filter(|&p| (1..=65535).contains(&p)) {
        id.insert("last_port".to_owned(), json!(lp));
    }
    if let Some(nova) = map.get("nova").and_then(Value::as_object) {
        id.insert("nova".to_owned(), Value::Object(nova.clone()));
    }

    let mut issues = Vec::new();
    if private_key.is_empty() {
        issues.push("Нет private_key".to_owned());
    }
    if public_pem.is_empty() {
        issues.push("Нет endpoint_pub_key".to_owned());
    }
    if ep_v4.is_empty() && ep_v6.is_empty() {
        issues.push("Нет адреса сервера (endpoint_v4 / endpoint_v6)".to_owned());
    }
    if ipv4.is_empty() && ipv6.is_empty() {
        issues.push("Нет внутреннего адреса (ipv4 / ipv6)".to_owned());
    }
    if !ipv4.is_empty() && !matches!(ipv4.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
        issues.push("ipv4 не IPv4-адрес".to_owned());
    }
    if !ipv6.is_empty() {
        let valid_v6 = matches!(ipv6.parse::<IpAddr>(), Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none());
        if !valid_v6 {
            issues.push("ipv6 не IPv6-адрес".to_owned());
        }
    }
    (Value::Object(id), issues)
}

pub fn masque_fingerprint(identity: &Value) -> String {
    let raw = identity
        .get("private_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    sha256_hex(&format!("masque\n{cleaned}"))
}

fn match_group(value: &str) -> &'static str {
    let text = value.trim();
    for &g in GROUPS {
        if g == text || g.eq_ignore_ascii_case(text) {
            return g;
        }
    }
    ""
}

fn is_valid_sub_slug(sub: &str) -> bool {
    let bytes = sub.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 80
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn normalize_selection(sel: &Value) -> Value {
    let Some(map) = sel.as_object() else {
        return json!({"version": 1, "mode": "auto"});
    };
    let mode_raw = map.get("mode").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    let mode = match mode_raw.as_str() {
        "group" | "profile" | "opera" | "tor" => mode_raw,
        _ => "auto".to_owned(),
    };
    if mode == "opera" {
        let region = normalize_opera_region(
            map.get("region").and_then(Value::as_str).unwrap_or(""),
            "EU",
        );
        return json!({"version": 1, "mode": "opera", "region": region});
    }
    if mode == "tor" {
        let entry = normalize_tor_entry(map.get("entry").and_then(Value::as_str).unwrap_or(""));
        return json!({"version": 1, "mode": "tor", "entry": entry});
    }
    let mut out = Map::new();
    out.insert("version".to_owned(), json!(1));
    out.insert("mode".to_owned(), json!(mode));
    let mut group_str = String::new();
    if let Some(g) = map.get("group").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        group_str = g.to_owned();
        out.insert("group".to_owned(), json!(g));
    }
    let profile_str = map
        .get("profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| map.get("profile_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()));
    if let Some(p) = profile_str {
        out.insert("profile".to_owned(), json!(p));
    }
    let group_name = if !group_str.is_empty() {
        group_str.as_str()
    } else {
        profile_str.and_then(|p| p.split('/').next()).unwrap_or("")
    };
    if group_name.eq_ignore_ascii_case(GROUP_PROTON) {
        let cc = normalize_country(map.get("country").and_then(Value::as_str).unwrap_or(""));
        if !cc.is_empty() {
            out.insert("country".to_owned(), json!(cc));
        }
        if let Some(port) = map.get("port").and_then(normalize_proton_port) {
            out.insert("port".to_owned(), json!(port));
        }
    }
    let sub = map
        .get("subscription")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if (group_str.eq_ignore_ascii_case(GROUP_CUSTOM) || group_str.eq_ignore_ascii_case(GROUP_VLESS))
        && is_valid_sub_slug(&sub)
    {
        out.insert("subscription".to_owned(), json!(sub));
    }
    Value::Object(out)
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecordSummary {
    pub id: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub valid: bool,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub subscription: String,
}

fn is_legacy_seed_copy(r: &RecordSummary) -> bool {
    if r.group != GROUP_CLOUDFLARE {
        return false;
    }
    let Some((base, tail)) = r.name.rsplit_once(" (legacy") else {
        return false;
    };
    let tail_ok = tail == ")"
        || tail
            .strip_suffix(')')
            .and_then(|s| s.strip_prefix(' '))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if !tail_ok {
        return false;
    }
    base.len() > 5
        && base[..5].eq_ignore_ascii_case("WARPv")
        && base[5..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn group_records<'a>(records: &'a [RecordSummary], group: &str) -> Vec<&'a RecordSummary> {
    records
        .iter()
        .filter(|r| {
            r.group == group
                || (group == GROUP_CUSTOM && r.group == GROUP_VLESS)
                || (group == GROUP_VLESS && r.group == GROUP_CUSTOM)
        })
        .collect()
}

pub fn resolve_effective_selection(sel: &Value, records: &[RecordSummary]) -> Value {
    let raw_mode = sel
        .as_object()
        .and_then(|m| m.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let normalized = normalize_selection(sel);
    let mode = normalized["mode"].as_str().unwrap_or("auto");

    if mode == "opera" {
        return json!({
            "mode": "opera",
            "region": normalized["region"],
            "group": "",
            "profile_id": "",
            "reason": "",
        });
    }
    if mode == "tor" {
        return json!({
            "mode": "tor",
            "entry": normalized["entry"],
            "group": "",
            "profile_id": "",
            "reason": "",
        });
    }
    if mode == "profile" {
        let wanted = normalized.get("profile").and_then(Value::as_str).unwrap_or("");
        let found = records
            .iter()
            .find(|r| r.id == wanted)
            .or_else(|| records.iter().find(|r| !wanted.is_empty() && r.id.eq_ignore_ascii_case(wanted)));
        if let Some(rec) = found {
            return json!({
                "mode": "profile",
                "group": rec.group,
                "profile_id": rec.id,
                "reason": if rec.valid { "" } else { "профиль с ошибками" },
            });
        }
        let grp = wanted
            .split_once('/')
            .map(|(g, _)| match_group(g))
            .unwrap_or("");
        if grp == GROUP_PROTON {
            return json!({
                "mode": "profile",
                "group": grp,
                "profile_id": wanted,
                "reason": "профиль удалён",
            });
        }
        if !grp.is_empty() {
            return json!({
                "mode": "group",
                "group": grp,
                "profile_id": "",
                "reason": "профиль удалён",
            });
        }
        return json!({"mode": "auto", "group": "", "profile_id": "", "reason": "профиль удалён"});
    }
    if mode == "group" {
        let grp = match_group(normalized.get("group").and_then(Value::as_str).unwrap_or(""));
        if grp.is_empty() {
            return json!({"mode": "auto", "group": "", "profile_id": "", "reason": "неизвестная группа"});
        }
        let sub = normalized.get("subscription").and_then(Value::as_str).unwrap_or("");
        let members: Vec<&RecordSummary> = group_records(records, grp)
            .into_iter()
            .filter(|r| r.valid && !is_legacy_seed_copy(r) && (sub.is_empty() || r.subscription == sub))
            .collect();
        let mut out = Map::new();
        out.insert("mode".to_owned(), json!("group"));
        out.insert("group".to_owned(), json!(grp));
        out.insert("profile_id".to_owned(), json!(""));
        out.insert(
            "reason".to_owned(),
            json!(if members.is_empty() { "в группе нет профилей" } else { "" }),
        );
        if !sub.is_empty() {
            out.insert("subscription".to_owned(), json!(sub));
        }
        if grp == GROUP_PROTON {
            let cc = normalized.get("country").and_then(Value::as_str).unwrap_or("");
            if !cc.is_empty() {
                out.insert("country".to_owned(), json!(cc));
                if !members.is_empty() && !members.iter().any(|r| proton_country_of(&r.name) == cc) {
                    out.insert("reason".to_owned(), json!("нет профилей этой страны"));
                }
            }
        }
        return Value::Object(out);
    }
    let valid_mode = matches!(raw_mode.as_str(), "" | "auto" | "group" | "profile" | "opera" | "tor");
    json!({
        "mode": "auto",
        "group": "",
        "profile_id": "",
        "reason": if valid_mode { "" } else { "неизвестный режим" },
    })
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NatPart {
    Text(String),
    Num(u64),
}

fn natural_key(name: &str) -> (Vec<NatPart>, String, String) {
    let lower = name.to_lowercase();
    let mut parts = Vec::new();
    let mut cur_digits = false;
    let mut start = 0usize;
    for (idx, ch) in lower.char_indices() {
        let is_d = ch.is_ascii_digit();
        if idx > 0 && is_d != cur_digits {
            let slice = &lower[start..idx];
            if cur_digits {
                parts.push(NatPart::Num(slice.parse().unwrap_or(u64::MAX)));
            } else {
                parts.push(NatPart::Text(slice.to_owned()));
            }
            start = idx;
        }
        cur_digits = is_d;
    }
    if start < lower.len() {
        let slice = &lower[start..];
        if cur_digits {
            parts.push(NatPart::Num(slice.parse().unwrap_or(u64::MAX)));
        } else {
            parts.push(NatPart::Text(slice.to_owned()));
        }
    }
    (parts, lower, name.to_owned())
}

fn stat_f64(entry: Option<&Map<String, Value>>, key: &str, default: f64) -> f64 {
    entry
        .and_then(|e| e.get(key))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
        .unwrap_or(default)
}

fn stat_i64(entry: Option<&Map<String, Value>>, key: &str, default: i64) -> i64 {
    entry
        .and_then(|e| e.get(key))
        .and_then(|v| if v.is_boolean() { None } else { v.as_i64() })
        .unwrap_or(default)
}

fn endpoint_is_name(r: &RecordSummary) -> bool {
    let Some((host, _)) = split_endpoint(&r.endpoint) else {
        return false;
    };
    host.parse::<IpAddr>().is_err()
}

fn record_matches_preferred(r: &RecordSummary, preferred: &str) -> bool {
    if preferred.is_empty() {
        return false;
    }
    if preferred.contains('/') {
        r.id.eq_ignore_ascii_case(preferred)
    } else {
        r.group == GROUP_CLOUDFLARE && r.name.eq_ignore_ascii_case(preferred)
    }
}

fn move_to_front(records: &mut Vec<&RecordSummary>, preferred: &str) {
    if let Some(pos) = records.iter().position(|r| record_matches_preferred(r, preferred)) {
        let item = records.remove(pos);
        records.insert(0, item);
    }
}

fn identity_round_robin<'a>(records: Vec<&'a RecordSummary>, preferred: &str) -> Vec<&'a RecordSummary> {
    let mut input = records;
    input.sort_by_key(|r| (endpoint_is_name(r), r.name.to_lowercase()));
    let mut order_keys: Vec<String> = Vec::new();
    let mut buckets: HashMap<String, Vec<&'a RecordSummary>> = HashMap::new();
    for r in input {
        if !buckets.contains_key(&r.identity) {
            order_keys.push(r.identity.clone());
        }
        buckets.entry(r.identity.clone()).or_default().push(r);
    }
    let mut ordered = Vec::new();
    let mut remaining = true;
    while remaining {
        remaining = false;
        for key in &order_keys {
            if let Some(b) = buckets.get_mut(key) {
                if !b.is_empty() {
                    ordered.push(b.remove(0));
                    if !b.is_empty() {
                        remaining = true;
                    }
                }
            }
        }
    }
    move_to_front(&mut ordered, preferred);
    ordered
}

fn generated_metrics(gen_state: Option<&Map<String, Value>>, r: &RecordSummary) -> (i64, f64) {
    let Some(profiles) = gen_state.and_then(|g| g.get("profiles")).and_then(Value::as_object) else {
        return (0, f64::INFINITY);
    };
    let entry = profiles
        .get(&r.name)
        .or_else(|| profiles.get(&r.id))
        .and_then(Value::as_object);
    (stat_i64(entry, "failures", 0), stat_f64(entry, "rtt_ms", f64::INFINITY))
}

fn cloudflare_segments<'a>(
    records: Vec<&'a RecordSummary>,
    preferred: &str,
    gen_state: Option<&Map<String, Value>>,
) -> (Vec<&'a RecordSummary>, Vec<&'a RecordSummary>, Vec<&'a RecordSummary>) {
    let mut generated = Vec::new();
    let mut pool = Vec::new();
    for r in records {
        if r.origin == "generated" {
            generated.push(r);
        } else {
            pool.push(r);
        }
    }
    let gen_cmp = |a: &&RecordSummary, b: &&RecordSummary| {
        let (fa, ra) = generated_metrics(gen_state, a);
        let (fb, rb) = generated_metrics(gen_state, b);
        fa.cmp(&fb)
            .then_with(|| ra.total_cmp(&rb))
            .then_with(|| natural_key(&a.name).cmp(&natural_key(&b.name)))
    };
    let mut healthy: Vec<&RecordSummary> = generated
        .iter()
        .copied()
        .filter(|r| generated_metrics(gen_state, r).0 == 0)
        .collect();
    healthy.sort_by(gen_cmp);
    healthy.truncate(AUTO_GENERATED_LEAD_LIMIT);
    let lead_ids: HashSet<&str> = healthy.iter().map(|r| r.id.as_str()).collect();
    let mut rest: Vec<&RecordSummary> = generated
        .into_iter()
        .filter(|r| !lead_ids.contains(r.id.as_str()))
        .collect();
    rest.sort_by(gen_cmp);
    (healthy, identity_round_robin(pool, preferred), rest)
}

fn stats_entry<'a>(stats: &'a Map<String, Value>, id: &str) -> Option<&'a Map<String, Value>> {
    stats.get(id).and_then(Value::as_object)
}

fn proton_liveness_rank(entry: Option<&Map<String, Value>>, now: f64) -> u8 {
    let probe_ok = stat_f64(entry, "hs_ok_at", 0.0);
    let probe_fail = stat_f64(entry, "hs_fail_at", 0.0);
    let latest = probe_ok.max(probe_fail);
    if latest == 0.0 || !(0.0..PROTON_PROBE_MEMORY_SEC).contains(&(now - latest)) {
        return 1;
    }
    let last_ok = stat_f64(entry, "last_ok_at", 0.0);
    if probe_ok >= probe_fail {
        let last_fail = stat_f64(entry, "last_fail_at", 0.0);
        if probe_ok > last_fail || last_ok >= last_fail { 0 } else { 1 }
    } else if last_ok > probe_fail {
        0
    } else {
        2
    }
}

fn proton_order<'a>(
    mut records: Vec<&'a RecordSummary>,
    stats: &Map<String, Value>,
    now: f64,
) -> Vec<&'a RecordSummary> {
    records.sort_by(|a, b| {
        let key = |r: &RecordSummary| {
            let e = stats_entry(stats, &r.id);
            let last_ok = stat_f64(e, "last_ok_at", 0.0);
            let last_fail = stat_f64(e, "last_fail_at", 0.0);
            let rtt = stat_f64(e, "rtt_ms", f64::INFINITY);
            let (bucket, tie) = if last_ok > 0.0 && last_ok >= last_fail {
                (0u8, 0.0)
            } else if last_fail > last_ok && (0.0..PROTON_FAILURE_MEMORY_SEC).contains(&(now - last_fail)) {
                (2u8, last_fail)
            } else {
                (1u8, 0.0)
            };
            (
                proton_liveness_rank(e, now),
                bucket,
                tie,
                rtt,
                stat_i64(e, "fail", 0),
                natural_key(&r.name),
            )
        };
        let ka = key(a);
        let kb = key(b);
        ka.0.cmp(&kb.0)
            .then_with(|| ka.1.cmp(&kb.1))
            .then_with(|| ka.2.total_cmp(&kb.2))
            .then_with(|| ka.3.total_cmp(&kb.3))
            .then_with(|| ka.4.cmp(&kb.4))
            .then_with(|| ka.5.cmp(&kb.5))
    });
    records
}

fn vless_order<'a>(
    mut records: Vec<&'a RecordSummary>,
    stats: &Map<String, Value>,
    now: f64,
) -> Vec<&'a RecordSummary> {
    records.sort_by(|a, b| {
        let key = |r: &RecordSummary| {
            let e = stats_entry(stats, &r.id);
            let last_ok = stat_f64(e, "last_ok_at", 0.0);
            let last_fail = stat_f64(e, "last_fail_at", 0.0);
            let fresh_ok = last_ok > 0.0 && (0.0..VLESS_MEMORY_SEC).contains(&(now - last_ok)) && last_ok >= last_fail;
            let rtt = e.and_then(|m| m.get("rtt_ms")).and_then(Value::as_f64);
            let rtt_at = stat_f64(e, "rtt_at", 0.0);
            let fresh_rtt = rtt.is_some() && rtt_at > 0.0 && (0.0..VLESS_MEMORY_SEC).contains(&(now - rtt_at));
            let bucket = if fresh_ok {
                0u8
            } else if fresh_rtt {
                1u8
            } else if last_fail == 0.0 {
                2u8
            } else {
                3u8
            };
            let dist = if fresh_rtt { rtt.unwrap_or(0.0) as i64 } else { PROTON_UNKNOWN_DISTANCE_MS };
            (bucket, dist, last_fail, natural_key(&r.name))
        };
        let ka = key(a);
        let kb = key(b);
        ka.0.cmp(&kb.0)
            .then_with(|| ka.1.cmp(&kb.1))
            .then_with(|| ka.2.total_cmp(&kb.2))
            .then_with(|| ka.3.cmp(&kb.3))
    });
    records
}

fn stats_order<'a>(mut records: Vec<&'a RecordSummary>, stats: &Map<String, Value>) -> Vec<&'a RecordSummary> {
    records.sort_by_key(|r| (stat_i64(stats_entry(stats, &r.id), "fail", 0), natural_key(&r.name)));
    records
}

fn masque_locked_out(r: &RecordSummary, stats: &Map<String, Value>, now: f64) -> bool {
    let e = stats_entry(stats, &r.id);
    let streak = stat_i64(e, "fail_streak", 0);
    let last_fail = stat_f64(e, "last_fail_at", 0.0);
    streak >= AUTO_MASQUE_FAILURE_LIMIT && (0.0..AUTO_MASQUE_LOCKOUT_SEC).contains(&(now - last_fail))
}

fn backend_for_kind(kind: &str) -> &'static str {
    match kind {
        "masque" => "masque",
        "vless" | "proxy" => "vless",
        _ => "awg",
    }
}

fn attempt_json(r: &RecordSummary, proton_port: Option<u16>) -> Value {
    let mut out = json!({
        "backend": backend_for_kind(&r.kind),
        "profile_id": r.id,
        "group": r.group,
        "subscription": r.subscription,
    });
    if r.group == GROUP_PROTON && r.origin == "generated" {
        out["proton_port"] = json!(proton_port.unwrap_or(51820));
    }
    out
}

pub fn build_attempt_plan(
    records: &[RecordSummary],
    sel: &Value,
    preferred_id: &str,
    gen_state: Option<&Map<String, Value>>,
    stats: &Map<String, Value>,
    now: f64,
) -> Vec<Value> {
    let effective = resolve_effective_selection(sel, records);
    let proton_port = normalize_selection(sel).get("port").and_then(normalize_proton_port);
    let preferred = preferred_id.trim();
    let valid: Vec<&RecordSummary> = records
        .iter()
        .filter(|r| !r.id.is_empty() && r.valid && !is_legacy_seed_copy(r))
        .collect();

    let mode = effective["mode"].as_str().unwrap_or("auto");
    if mode == "opera" {
        return vec![json!({"backend": "opera", "region": effective["region"], "profile_id": Value::Null})];
    }
    if mode == "tor" {
        return vec![json!({"backend": "tor", "entry": effective["entry"], "profile_id": Value::Null})];
    }
    if mode == "profile" {
        let pid = effective["profile_id"].as_str().unwrap_or("");
        if let Some(rec) = records.iter().find(|r| r.id == pid && r.valid) {
            return vec![attempt_json(rec, proton_port)];
        }
        return Vec::new();
    }
    if mode == "group" {
        let grp = effective["group"].as_str().unwrap_or("");
        let members: Vec<&RecordSummary> = valid
            .iter()
            .copied()
            .filter(|r| {
                r.group == grp
                    || (grp == GROUP_CUSTOM && r.group == GROUP_VLESS)
                    || (grp == GROUP_VLESS && r.group == GROUP_CUSTOM)
            })
            .collect();
        let ordered = if grp == GROUP_CLOUDFLARE {
            let (mut lead, pool, mut rest) = cloudflare_segments(members, preferred, gen_state);
            move_to_front(&mut lead, preferred);
            move_to_front(&mut rest, preferred);
            let mut all = lead;
            all.extend(pool);
            all.extend(rest);
            all
        } else if grp == GROUP_PROTON {
            let cc = effective.get("country").and_then(Value::as_str).unwrap_or("");
            let filtered: Vec<&RecordSummary> = members
                .into_iter()
                .filter(|r| cc.is_empty() || proton_country_of(&r.name) == cc)
                .collect();
            let mut o = proton_order(filtered, stats, now);
            move_to_front(&mut o, preferred);
            o
        } else if grp == GROUP_VLESS || grp == GROUP_CUSTOM {
            let sub = effective.get("subscription").and_then(Value::as_str).unwrap_or("");
            let filtered: Vec<&RecordSummary> = members
                .into_iter()
                .filter(|r| {
                    if !sub.is_empty() {
                        r.subscription == sub
                    } else {
                        r.subscription != NOVA_LIST_SUBSCRIPTION
                    }
                })
                .collect();
            let mut o = vless_order(filtered, stats, now);
            move_to_front(&mut o, preferred);
            o
        } else {
            let mut o = stats_order(members, stats);
            move_to_front(&mut o, preferred);
            o
        };
        return ordered.into_iter().map(|r| attempt_json(r, proton_port)).collect();
    }

    let members_of = |grp: &str| -> Vec<&RecordSummary> {
        valid
            .iter()
            .copied()
            .filter(|r| {
                r.group == grp
                    || (grp == GROUP_CUSTOM && r.group == GROUP_VLESS)
                    || (grp == GROUP_VLESS && r.group == GROUP_CUSTOM)
            })
            .collect()
    };

    // Owner Auto order: Proton > Nova > WARP (CF AWG) > MASQUE > Opera > Tor
    let proton_all = proton_order(members_of(GROUP_PROTON), stats, now);
    let mut proton_head: Vec<&RecordSummary> = proton_all.iter().copied().take(AUTO_PROTON_LIMIT).collect();
    if !proton_head.iter().any(|r| record_matches_preferred(r, preferred))
        && proton_all.iter().any(|r| record_matches_preferred(r, preferred))
    {
        let mut fronted = proton_all;
        move_to_front(&mut fronted, preferred);
        proton_head = fronted.into_iter().take(AUTO_PROTON_LIMIT).collect();
    } else {
        move_to_front(&mut proton_head, preferred);
    }

    let has_nova = valid.iter().any(|r| r.subscription == NOVA_LIST_SUBSCRIPTION);
    let (mut lead, pool, mut rest) = cloudflare_segments(members_of(GROUP_CLOUDFLARE), preferred, gen_state);
    move_to_front(&mut lead, preferred);
    move_to_front(&mut rest, preferred);
    let mut masque: Vec<&RecordSummary> = stats_order(members_of(GROUP_MASQUE), stats)
        .into_iter()
        .filter(|r| !masque_locked_out(r, stats, now))
        .collect();
    move_to_front(&mut masque, preferred);

    let mut plan: Vec<Value> = proton_head.into_iter().map(|r| attempt_json(r, proton_port)).collect();
    if has_nova {
        plan.push(json!({"backend": "nova-list", "profile_id": Value::Null}));
    }
    for r in lead.into_iter().chain(pool).chain(rest).chain(masque) {
        plan.push(attempt_json(r, proton_port));
    }
    for reg in OPERA_REGIONS {
        plan.push(json!({"backend": "opera", "region": reg, "profile_id": Value::Null}));
    }
    plan.push(json!({"backend": "tor", "entry": "auto", "profile_id": Value::Null}));

    if let Some(rem) = valid.iter().copied().find(|r| r.id == preferred) {
        let mut reordered = vec![attempt_json(rem, proton_port)];
        for item in plan {
            if item.get("profile_id").and_then(Value::as_str) != Some(preferred) {
                reordered.push(item);
            }
        }
        plan = reordered;
    }
    plan.push(json!({"backend": "warp-cli", "profile_id": Value::Null}));
    plan
}

pub fn auto_mode_of(attempt: &Value) -> &'static str {
    let Some(map) = attempt.as_object() else {
        return "";
    };
    let backend = map.get("backend").and_then(Value::as_str).unwrap_or("");
    match backend {
        "nova-list" => return "nova",
        "warp-cli" => return "warp",
        "opera" => return "opera",
        "tor" => return "tor",
        _ => {}
    }
    let profile = map.get("profile").and_then(Value::as_object);
    let group = profile
        .and_then(|p| p.get("group"))
        .or_else(|| map.get("group"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let sub = profile
        .and_then(|p| p.get("subscription"))
        .or_else(|| map.get("subscription"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if group == GROUP_PROTON {
        "proton"
    } else if sub == NOVA_LIST_SUBSCRIPTION {
        "nova"
    } else if group == GROUP_CLOUDFLARE {
        "warp"
    } else if group == GROUP_MASQUE {
        "masque"
    } else if group == GROUP_CUSTOM || group == GROUP_VLESS {
        "custom"
    } else {
        ""
    }
}

pub fn auto_modes_missing(plan: &[Value]) -> Vec<&'static str> {
    let mut present = HashSet::new();
    for item in plan {
        let has_target = item.get("profile").is_some_and(Value::is_object)
            || item.get("profile_id").is_some_and(Value::is_string)
            || matches!(
                item.get("backend").and_then(Value::as_str),
                Some("nova-list" | "opera" | "tor")
            );
        if has_target {
            let m = auto_mode_of(item);
            if !m.is_empty() {
                present.insert(m);
            }
        }
    }
    AUTO_MODE_ORDER
        .iter()
        .copied()
        .filter(|m| !present.contains(m))
        .collect()
}

fn attempt_str_field<'a>(a: &'a Value, key: &str) -> &'a str {
    a.get("profile")
        .and_then(|p| p.get(key))
        .or_else(|| a.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn attempt_pid(a: &Value) -> &str {
    a.get("profile")
        .and_then(|p| p.get("id"))
        .or_else(|| a.get("profile_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

pub fn build_recovery_plan(plan: &[Value], failed_id: &str, budget: usize) -> Vec<Value> {
    let entries: Vec<&Value> = plan
        .iter()
        .filter(|a| {
            a.get("backend").and_then(Value::as_str) != Some("warp-cli")
                && (a.get("profile").is_some_and(Value::is_object)
                    || a.get("profile_id").is_some_and(Value::is_string))
        })
        .collect();
    let failed_attempt = entries.iter().copied().find(|a| attempt_pid(a) == failed_id);
    let identity = failed_attempt.map(|a| attempt_str_field(a, "identity")).unwrap_or("");
    let mut others = Vec::new();
    let mut mates = Vec::new();
    for attempt in entries {
        if attempt_pid(attempt) == failed_id {
            continue;
        }
        if !identity.is_empty() && attempt_str_field(attempt, "identity") == identity {
            mates.push(attempt.clone());
        } else {
            others.push(attempt.clone());
        }
    }
    let alone = failed_attempt.is_some() && others.is_empty() && mates.is_empty();
    let mut out = Vec::new();
    if let Some(fa) = failed_attempt {
        if attempt_str_field(fa, "group") == GROUP_PROTON || alone {
            out.push(fa.clone());
        }
    }
    out.extend(others);
    out.extend(mates);
    out.truncate(budget);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_plan_follows_proton_nova_warp_masque_opera_tor_order() {
        let records = vec![
            RecordSummary {
                id: "AWG Cloudflare/WARPgen_01".into(),
                group: GROUP_CLOUDFLARE.into(),
                name: "WARPgen_01".into(),
                kind: "awg".into(),
                origin: "generated".into(),
                valid: true,
                identity: "k1".into(),
                endpoint: "162.159.192.1:2408".into(),
                subscription: String::new(),
            },
            RecordSummary {
                id: "AWG Proton/NL-FREE-1".into(),
                group: GROUP_PROTON.into(),
                name: "NL-FREE-1".into(),
                kind: "awg".into(),
                origin: "generated".into(),
                valid: true,
                identity: "k2".into(),
                endpoint: "1.2.3.4:443".into(),
                subscription: String::new(),
            },
            RecordSummary {
                id: "MASQUE/Cloudflare MASQUE 1".into(),
                group: GROUP_MASQUE.into(),
                name: "Cloudflare MASQUE 1".into(),
                kind: "masque".into(),
                origin: "generated".into(),
                valid: true,
                identity: "m1".into(),
                endpoint: "162.159.198.1:443".into(),
                subscription: String::new(),
            },
            RecordSummary {
                id: "Custom/NOVA_1".into(),
                group: GROUP_CUSTOM.into(),
                name: "NOVA_1".into(),
                kind: "proxy".into(),
                origin: "subscription".into(),
                valid: true,
                identity: "n1".into(),
                endpoint: "5.6.7.8:443".into(),
                subscription: NOVA_LIST_SUBSCRIPTION.into(),
            },
            RecordSummary {
                id: "Custom/UserNode".into(),
                group: GROUP_CUSTOM.into(),
                name: "UserNode".into(),
                kind: "proxy".into(),
                origin: "imported".into(),
                valid: true,
                identity: "u1".into(),
                endpoint: "9.9.9.9:443".into(),
                subscription: String::new(),
            },
        ];
        let plan = build_attempt_plan(&records, &json!({"mode": "auto"}), "", None, &Map::new(), 1000.0);
        let modes: Vec<&str> = plan.iter().map(auto_mode_of).collect();
        assert_eq!(modes, vec!["proton", "nova", "warp", "masque", "opera", "opera", "opera", "tor", "warp"]);
        assert_eq!(plan.last().unwrap()["backend"], "warp-cli");
    }

    #[test]
    fn awg_validation_and_fingerprint_work() {
        let conf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\nEndpoint = 1.2.3.4:51820\n";
        assert!(validate_awg_conf(conf).is_empty());
        assert_eq!(awg_fingerprint(conf).len(), 64);
        assert_eq!(live_check_conflict(conf, conf, GROUP_PROTON), "single_session");
    }
}
