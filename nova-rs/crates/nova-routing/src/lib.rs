#![forbid(unsafe_code)]

pub mod failover;
pub mod flap;
pub mod glass;
pub mod profiles;
pub mod routing;
pub mod slots;
pub mod verdicts;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use profiles::RecordSummary;
use routing::PacRoutesReq;
use slots::MakeEgressReq;

pub fn dispatch(op: &str, req_json: &str) -> Result<String, String> {
    let req: Value = if req_json.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(req_json).map_err(|e| format!("invalid json: {e}"))?
    };

    let data = match op {
        "selector_spec" => slots::selector_spec(),
        "normalize_country" => {
            let v = req.get("value").and_then(Value::as_str).unwrap_or("");
            json!(slots::normalize_country(v))
        }
        "is_foreign_country" => {
            let v = req.get("value").and_then(Value::as_str).unwrap_or("");
            json!(slots::is_foreign_country(v))
        }
        "is_ai_safe_country" => {
            let v = req.get("value").and_then(Value::as_str).unwrap_or("");
            json!(slots::is_ai_safe_country(v))
        }
        "order_countries" => {
            let codes: Vec<String> = serde_json::from_value(req.get("codes").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?;
            json!(slots::order_countries(&codes))
        }
        "primary_kind_of_group" => {
            let g = req.get("group").and_then(Value::as_str).unwrap_or("");
            json!(slots::primary_kind_of_group(g))
        }
        "proton_country_of" => {
            let n = req.get("name").and_then(Value::as_str).unwrap_or("");
            json!(slots::proton_country_of(n))
        }
        "normalize_proton_port" => json!(req.get("value").and_then(slots::normalize_proton_port)),
        "primary_choice_from_selection" => {
            slots::primary_choice_from_selection(req.get("selection").unwrap_or(&Value::Null))
        }
        "selection_for_primary" => slots::selection_for_primary(
            req.get("kind").and_then(Value::as_str).unwrap_or(""),
            req.get("country").and_then(Value::as_str).unwrap_or(""),
            req.get("profile").and_then(Value::as_str).unwrap_or(""),
            req.get("port"),
            req.get("region").and_then(Value::as_str).unwrap_or(""),
            req.get("entry").and_then(Value::as_str).unwrap_or(""),
        ),
        "primary_indicator_label" => json!(slots::primary_indicator_label(
            req.get("backend").and_then(Value::as_str).unwrap_or(""),
            req.get("profile_id").and_then(Value::as_str).unwrap_or(""),
            req.get("connected").and_then(Value::as_bool).unwrap_or(false),
            req.get("choice_kind").and_then(Value::as_str).unwrap_or(""),
            req.get("protocol").and_then(Value::as_str).unwrap_or(""),
            req.get("region").and_then(Value::as_str).unwrap_or(""),
        )),
        "primary_ports" => {
            let (s, h) = slots::primary_ports(req.get("kind").and_then(Value::as_str).unwrap_or(""));
            json!({"socks_port": s, "http_port": h})
        }
        "primary_pac_tokens" => {
            let hp = req.get("http_port").and_then(Value::as_u64).map(|p| p as u16);
            let sp = req.get("socks_port").and_then(Value::as_u64).map(|p| p as u16);
            json!(slots::primary_pac_tokens(
                req.get("kind").and_then(Value::as_str).unwrap_or(""),
                hp,
                sp,
            ))
        }
        "primary_attempt" => slots::primary_attempt(
            req.get("state").unwrap_or(&Value::Null),
            req.get("timeout").and_then(Value::as_f64).unwrap_or(2.5),
            req.get("first_byte_timeout").and_then(Value::as_f64).unwrap_or(1.4),
        ),
        "normalize_secondary_kind" => {
            json!(slots::normalize_secondary_kind(req.get("value").and_then(Value::as_str).unwrap_or("")))
        }
        "normalize_tor_entry" => {
            json!(slots::normalize_tor_entry(req.get("value").and_then(Value::as_str).unwrap_or("")))
        }
        "normalize_opera_region" => json!(slots::normalize_opera_region(
            req.get("value").and_then(Value::as_str).unwrap_or(""),
            req.get("default").and_then(Value::as_str).unwrap_or("EU"),
        )),
        "normalize_secondary_mode" => {
            json!(slots::normalize_secondary_mode(req.get("value").and_then(Value::as_str).unwrap_or("")))
        }
        "normalize_secondary_block" => {
            let mode = req
                .get("block")
                .and_then(|b| b.as_object().and_then(|m| m.get("mode")).or(Some(b)))
                .and_then(Value::as_str)
                .unwrap_or("");
            json!({"mode": slots::normalize_secondary_mode(mode)})
        }
        "normalize_secondary_profile_block" => {
            slots::normalize_secondary_profile_block(req.get("block").unwrap_or(&Value::Null))
        }
        "secondary_choice" => slots::secondary_choice(req.get("settings").unwrap_or(&Value::Null)),
        "secondary_pill_key" => slots::secondary_pill_key(req.get("choice").unwrap_or(&Value::Null)).into(),
        "secondary_choice_for_pill" => slots::secondary_choice_for_pill(
            req.get("pill_key").and_then(Value::as_str).unwrap_or(""),
            req.get("current").unwrap_or(&Value::Null),
        ),
        "secondary_needed" => {
            let empty_map = Map::new();
            let routes = req.get("routes").and_then(Value::as_object).unwrap_or(&empty_map);
            json!(slots::secondary_needed(
                req.get("secondary_mode").and_then(Value::as_str).unwrap_or("auto"),
                req.get("primary_up").and_then(Value::as_bool).unwrap_or(false),
                req.get("primary_foreign").and_then(Value::as_bool).unwrap_or(false),
                req.get("primary_kind").and_then(Value::as_str).unwrap_or(""),
                req.get("primary_country").and_then(Value::as_str).unwrap_or(""),
                routes,
            ))
        }
        "secondary_auto_should_defer_startup" => {
            let empty_map = Map::new();
            let routes = req.get("routes").and_then(Value::as_object).unwrap_or(&empty_map);
            json!(slots::secondary_auto_should_defer_startup(
                req.get("secondary_mode").and_then(Value::as_str).unwrap_or("auto"),
                req.get("primary_choice_kind").and_then(Value::as_str).unwrap_or("auto"),
                routes,
            ))
        }
        "secondary_attempts" => json!(slots::secondary_attempts(
            req.get("choice").unwrap_or(&Value::Null),
            req.get("last").unwrap_or(&Value::Null),
            req.get("primary_kind").and_then(Value::as_str).unwrap_or(""),
        )),
        "secondary_indicator_label" => json!(slots::secondary_indicator_label(
            req.get("kind").and_then(Value::as_str).unwrap_or(""),
            req.get("region").and_then(Value::as_str).unwrap_or(""),
            req.get("standby").and_then(Value::as_bool).unwrap_or(false),
        )),
        "secondary_ports" => {
            let (h, s) = slots::secondary_ports(req.get("kind").and_then(Value::as_str).unwrap_or(""));
            json!({"http_port": h, "socks_port": s})
        }
        "secondary_pac_tokens" => {
            let hp = req.get("http_port").and_then(Value::as_u64).map(|p| p as u16);
            let sp = req.get("socks_port").and_then(Value::as_u64).map(|p| p as u16);
            json!(slots::secondary_pac_tokens(
                req.get("kind").and_then(Value::as_str).unwrap_or(""),
                hp,
                sp,
            ))
        }
        "secondary_http_attempt" => slots::secondary_http_attempt(
            req.get("state").unwrap_or(&Value::Null),
            req.get("timeout").and_then(Value::as_f64).unwrap_or(3.0),
            req.get("first_byte_timeout").and_then(Value::as_f64).unwrap_or(2.4),
        ),
        "make_egress_state" => {
            let parsed: MakeEgressReq = serde_json::from_value(req).map_err(|e| e.to_string())?;
            slots::make_egress_state(&parsed)
        }
        "normalize_egress_state" => slots::normalize_egress_state(
            req.get("payload").unwrap_or(&Value::Null),
            req.get("now").and_then(Value::as_f64).unwrap_or(0.0),
        ),
        "ai_apps_auto_slots" => json!(slots::ai_apps_auto_slots(
            req.get("primary_up").and_then(Value::as_bool).unwrap_or(false),
            req.get("primary_country").and_then(Value::as_str).unwrap_or(""),
            req.get("secondary_up").and_then(Value::as_bool).unwrap_or(false),
            req.get("secondary_country").and_then(Value::as_str).unwrap_or(""),
            req.get("secondary_kind").and_then(Value::as_str).unwrap_or(""),
        )),
        "ai_apps_auto_slots_from_state" => {
            json!(slots::ai_apps_auto_slots_from_state(req.get("state").unwrap_or(&Value::Null)))
        }
        "browser_auto_slots" => {
            let (m, s) = slots::browser_auto_slots(
                req.get("primary_up").and_then(Value::as_bool).unwrap_or(false),
                req.get("secondary_up").and_then(Value::as_bool).unwrap_or(false),
                req.get("primary_foreign").and_then(Value::as_bool).unwrap_or(false),
                req.get("secondary_foreign").and_then(Value::as_bool).unwrap_or(false),
            );
            json!({"main": m, "second": s})
        }
        "route_chain" => {
            let slots_list: Vec<String> =
                serde_json::from_value(req.get("slots").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            json!(slots::route_chain(
                &slots_list,
                req.get("primary_up").and_then(Value::as_bool).unwrap_or(false),
                req.get("secondary_up").and_then(Value::as_bool).unwrap_or(false),
                req.get("primary_tokens").and_then(Value::as_str).unwrap_or(""),
                req.get("secondary_tokens").and_then(Value::as_str).unwrap_or(""),
                req.get("last_resort").and_then(Value::as_str).unwrap_or("DIRECT"),
            ))
        }
        "filter_profile_rows" => {
            let rows: Vec<(String, String)> =
                serde_json::from_value(req.get("rows").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            let q = req.get("query").and_then(Value::as_str).unwrap_or("");
            json!(slots::filter_profile_rows(&rows, q))
        }
        "parse_awg_conf" => {
            let text = req.get("text").and_then(Value::as_str).unwrap_or("");
            serde_json::to_value(profiles::parse_awg_conf(text)).map_err(|e| e.to_string())?
        }
        "awg_identity_key" => {
            let parsed: profiles::ParsedAwgConf =
                serde_json::from_value(req.get("parsed").cloned().unwrap_or(json!({"interface":{},"peer":{},"awg_lines":[]})))
                    .map_err(|e| e.to_string())?;
            let path = req.get("path_or_name").and_then(Value::as_str).unwrap_or("");
            json!(profiles::awg_identity_key(&parsed, path))
        }
        "validate_awg_conf" => {
            let text = req.get("text").and_then(Value::as_str).unwrap_or("");
            json!(profiles::validate_awg_conf(text))
        }
        "awg_fingerprint" => {
            let text = req.get("text").and_then(Value::as_str).unwrap_or("");
            json!(profiles::awg_fingerprint(text))
        }
        "live_check_conflict" => json!(profiles::live_check_conflict(
            req.get("check_text").and_then(Value::as_str).unwrap_or(""),
            req.get("live_text").and_then(Value::as_str).unwrap_or(""),
            req.get("group").and_then(Value::as_str).unwrap_or(""),
        )),
        "looks_like_masque_identity" => {
            json!(profiles::looks_like_masque_identity(req.get("obj").unwrap_or(&Value::Null)))
        }
        "normalize_masque_identity" => {
            let (id, issues) = profiles::normalize_masque_identity(req.get("obj").unwrap_or(&Value::Null));
            json!({"identity": id, "issues": issues})
        }
        "masque_fingerprint" => {
            json!(profiles::masque_fingerprint(req.get("identity").unwrap_or(&Value::Null)))
        }
        "normalize_selection" => profiles::normalize_selection(req.get("selection").unwrap_or(&Value::Null)),
        "resolve_effective_selection" => {
            let records: Vec<RecordSummary> =
                serde_json::from_value(req.get("profiles").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            profiles::resolve_effective_selection(req.get("selection").unwrap_or(&Value::Null), &records)
        }
        "build_attempt_plan" => {
            #[derive(Deserialize)]
            struct PlanReq {
                #[serde(default)]
                profiles: Vec<RecordSummary>,
                #[serde(default)]
                selection: Value,
                #[serde(default)]
                preferred_id: String,
                #[serde(default)]
                generated_state: Option<Map<String, Value>>,
                #[serde(default)]
                stats: Map<String, Value>,
                #[serde(default)]
                now: f64,
            }
            let p: PlanReq = serde_json::from_value(req).map_err(|e| e.to_string())?;
            Value::Array(profiles::build_attempt_plan(
                &p.profiles,
                &p.selection,
                &p.preferred_id,
                p.generated_state.as_ref(),
                &p.stats,
                p.now,
            ))
        }
        "auto_mode_of" => json!(profiles::auto_mode_of(req.get("attempt").unwrap_or(&Value::Null))),
        "auto_modes_missing" => {
            let plan: Vec<Value> = serde_json::from_value(req.get("plan").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?;
            json!(profiles::auto_modes_missing(&plan))
        }
        "build_recovery_plan" => {
            let plan: Vec<Value> = serde_json::from_value(req.get("plan").cloned().unwrap_or(json!([])))
                .map_err(|e| e.to_string())?;
            let failed = req.get("failed_id").and_then(Value::as_str).unwrap_or("");
            let budget = req
                .get("budget")
                .and_then(Value::as_u64)
                .map(|b| b as usize)
                .unwrap_or(profiles::DEFAULT_RECOVERY_BUDGET);
            Value::Array(profiles::build_recovery_plan(&plan, failed, budget))
        }
        "match_app_by_process_path" => {
            let path = req.get("path").and_then(Value::as_str).unwrap_or("");
            json!(routing::match_app_by_process_path(path))
        }
        "name_in_domains" => {
            let name = req.get("name").and_then(Value::as_str).unwrap_or("");
            let domains: Vec<String> =
                serde_json::from_value(req.get("domains").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            json!(routing::name_in_domains(name, &domains))
        }
        "drop_family_names" => {
            let rules: Map<String, Value> =
                serde_json::from_value(req.get("rules").cloned().unwrap_or(json!({})))
                    .map_err(|e| e.to_string())?;
            let domains: Vec<String> =
                serde_json::from_value(req.get("domains").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            Value::Object(routing::drop_family_names(&rules, &domains))
        }
        "dns_ai_route_labels" => json!(routing::dns_ai_route_labels(
            req.get("primary_up").and_then(Value::as_bool).unwrap_or(false),
            req.get("secondary_up").and_then(Value::as_bool).unwrap_or(false),
            req.get("state").unwrap_or(&Value::Null),
        )),
        "normalize_route_mode" => json!(routing::normalize_route_mode(
            req.get("value").and_then(Value::as_str).unwrap_or(""),
            req.get("default").and_then(Value::as_str).unwrap_or("auto"),
        )),
        "browser_mode_from_legacy_pac" => {
            json!(routing::browser_mode_from_legacy_pac(req.get("payload").unwrap_or(&Value::Null)))
        }
        "pinned_egress_label" => json!(routing::pinned_egress_label(
            req.get("app_key").and_then(Value::as_str).unwrap_or(""),
            req.get("settings").unwrap_or(&Value::Null),
        )),
        "reorder_labels" => {
            let mode = req.get("mode").and_then(Value::as_str).unwrap_or("auto");
            let labels: Vec<String> =
                serde_json::from_value(req.get("labels").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            json!(routing::reorder_labels(mode, &labels))
        }
        "pac_routes" => {
            let parsed: PacRoutesReq = serde_json::from_value(req).map_err(|e| e.to_string())?;
            routing::compute_pac_routes(&parsed)
        }
        "flap_hold_route" => json!(flap::hold_route(
            req.get("max_bad_probes").and_then(Value::as_i64).unwrap_or(5),
            req.get("window_sec").and_then(Value::as_f64).unwrap_or(12.0),
            req.get("was_usable").and_then(Value::as_bool).unwrap_or(false),
            req.get("now").and_then(Value::as_f64).unwrap_or(0.0),
            req.get("last_good_ts").and_then(Value::as_f64).unwrap_or(0.0),
            req.get("bad_streak").and_then(Value::as_i64).unwrap_or(0),
            req.get("transitioning").and_then(Value::as_bool).unwrap_or(false),
        )),
        "flap_penalty_note_down" => {
            let downs: Vec<f64> =
                serde_json::from_value(req.get("downs").cloned().unwrap_or(json!([])))
                    .map_err(|e| e.to_string())?;
            json!(flap::penalty_note_down(
                &downs,
                req.get("until").and_then(Value::as_f64).unwrap_or(0.0),
                req.get("threshold").and_then(Value::as_u64).unwrap_or(3) as usize,
                req.get("window_sec").and_then(Value::as_f64).unwrap_or(600.0),
                req.get("penalty_sec").and_then(Value::as_f64).unwrap_or(900.0),
                req.get("now").and_then(Value::as_f64).unwrap_or(0.0),
            ))
        }
        "verdict_host_key" | "verdict_unsafe_direct_domains" | "verdict_candidate_hosts" => {
            verdicts::verdict_batch_query(op, &req)?
        }
        "opera_failover_step" => {
            let action = req.get("action").and_then(Value::as_str).unwrap_or("");
            let state: failover::FailoverState =
                serde_json::from_value(req.get("state").cloned().unwrap_or(json!({})))
                    .map_err(|e| e.to_string())?;
            json!(failover::step(action, state, &req)?)
        }
        other => return Err(format!("unknown op: {other}")),
    };

    serde_json::to_string(&data).map_err(|e| format!("serialize failed: {e}"))
}
