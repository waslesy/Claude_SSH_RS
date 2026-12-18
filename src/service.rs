//! Explicitly scoped service evidence. Never return free-form journal messages.
use serde_json::{Value, json};

pub fn valid(unit: &str) -> bool {
    unit.len() <= 255
        && unit.ends_with(".service")
        && unit.as_bytes()[0].is_ascii_alphanumeric()
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@.:-".contains(&b))
}

pub fn command(unit: &str) -> String {
    debug_assert!(valid(unit));
    format!(
        "unit={}; {}",
        crate::ssh::quote(unit),
        include_str!("service.sh").replace("\r\n", "\n")
    )
}

fn event(record: &str) -> Option<Value> {
    let row: Value = serde_json::from_str(record).ok()?;
    let at = row["__REALTIME_TIMESTAMP"].as_str()?.parse::<u64>().ok()?;
    let kind = match row["MESSAGE_ID"].as_str()? {
        "fe6faa94e7774663a0da52717891d8ef" => "oom_kill",
        "d989611b15e44c9dbf31e3c81256e4ed" => "oomd_kill",
        "be02cf6855d2428ba40df7e9d022f03d" => "start_job_failed",
        "d9b373ed55a64feb8242e02dbe79a49c" => "unit_failure",
        _ => return None,
    };
    let reason = row["UNIT_RESULT"].as_str().filter(|s| token(s));
    let invocation = row["INVOCATION_ID"].as_str().filter(|s| id(s));
    Some(json!({"kind":kind,"at_us":at,"reason":reason,"invocation":invocation}))
}
fn token(s: &str) -> bool {
    !s.is_empty() && s.len() < 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse(unit: &str, bytes: &[u8]) -> Result<Value, String> {
    let mut out = json!({"service":unit,"state":"ok","app_journal":"unavailable","history_scope":"current_boot_pid1_last_16_failures_or_oom","cgroup_oom_kill":null,"MemoryPeak":null,"EffectiveMemoryMax":null});
    let mut events = Vec::new();
    let (mut denied, mut incomplete, mut success) = (false, false, false);
    for line in String::from_utf8_lossy(bytes).lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key {
            "State" if matches!(val, "not_found" | "permission_denied" | "unavailable") => {
                return Ok(json!({"service":unit,"state":val}));
            }
            "InvocationID" if id(val) => out[key] = json!(val),
            "Record" => match event(val) {
                Some(ev) if events.len() < 16 => events.push(ev),
                _ => incomplete = true,
            },
            "Denied" => denied = true,
            "Exit" => success = val == "0",
            "QueryWarning" => incomplete = true,
            "AppJournal"
                if matches!(
                    val,
                    "partial" | "unavailable" | "permission_denied" | "no_records" | "ok"
                ) =>
            {
                out["app_journal"] = json!(val)
            }
            "app_records" | "app_unreadable" | "app_error_hints" | "cgroup_oom"
            | "cgroup_oom_kill" | "cgroup_max" | "CPUUsageNSec" | "MemoryPeak" | "TasksCurrent"
            | "TasksMax" => out[key] = json!(val.parse::<u64>().ok()),
            "OOMPolicy" if token(val) => out[key] = json!(val),
            "LoadState" | "ActiveState" | "SubState" | "Result"
                if !val.is_empty()
                    && val.len() < 64
                    && val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                out[key] = json!(val)
            }
            "MemoryMax" | "EffectiveMemoryMax" if val == "infinity" => out[key] = json!(val),
            "ExecMainCode" | "ExecMainStatus" | "NRestarts" | "MemoryCurrent" | "MemoryMax"
            | "EffectiveMemoryMax" => out[key] = json!(val.parse::<u64>().ok()),
            _ => (),
        }
    }
    if out["LoadState"].is_null() {
        return Err("服务诊断未收到有效状态".into());
    }
    out["journal"] = json!(
        if !events.is_empty() && (denied || incomplete || !success) {
            "partial"
        } else if denied {
            "permission_denied"
        } else if !success || incomplete {
            "unavailable"
        } else if events.is_empty() {
            "no_records"
        } else {
            "ok"
        }
    );
    for ev in &mut events {
        if !out["InvocationID"].is_null() && !ev["invocation"].is_null() {
            ev["current_invocation"] = json!(out["InvocationID"] == ev["invocation"]);
        }
    }
    out["last_observed_failure"] = json!(
        events
            .iter()
            .find(|e| e["kind"] == "unit_failure" || e["kind"] == "start_job_failed")
    );
    out["events"] = json!(events);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_evidence() {
        for bad in [
            "*.service",
            "-a.service",
            "a;id.service",
            "a/b.service",
            "a.socket",
            "",
        ] {
            assert!(!valid(bad));
        }
        assert!(valid("app@1.service"));
        let failure = r#"{"MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","__REALTIME_TIMESTAMP":"123","UNIT_RESULT":"oom-kill","INVOCATION_ID":"11111111111111111111111111111111"}"#;
        for (props, logs, rc, expected) in [
            (
                "LoadState=loaded\\nResult=success\\nMemoryMax=512\\nNRestarts=3\\nInvocationID=22222222222222222222222222222222",
                failure,
                0,
                "ok",
            ),
            ("LoadState=loaded", "", 0, "no_records"),
            (
                "LoadState=loaded",
                "Warning: insufficient permissions",
                1,
                "permission_denied",
            ),
            ("LoadState=not-found", "", 0, "not_found"),
            ("Access denied", "", 1, "permission_denied"),
            ("LoadState=loaded", "", 1, "unavailable"),
            (
                "LoadState=loaded",
                "No journal files were found.",
                0,
                "unavailable",
            ),
            ("LoadState=loaded", failure, 1, "partial"),
            ("LoadState=loaded", "{\"MESSAGE\":null}", 0, "unavailable"),
        ] {
            let cmd = command("app.service")
                .replace("/usr/bin/systemctl", "fake_show")
                .replace("/usr/bin/journalctl", "fake_logs");
            let script = format!(
                r#"fake_show() {{ printf '%b\n' '{}'; }}
fake_logs() {{ case "$*" in *'_PID=1'*) printf '%s\n' '{}'; return {};; *) printf '%s\n' '{{"MESSAGE":"OOM-kill disabled; no out of memory event password=private"}}' '{{"MESSAGE":null}}';; esac; }}
{}"#,
                props, logs, rc, cmd
            );
            let result = std::process::Command::new("/bin/sh")
                .args(["-c", &script])
                .output()
                .unwrap();
            assert!(result.status.success());
            assert!(!String::from_utf8_lossy(&result.stdout).contains("private"));
            let v = parse("app.service", &result.stdout).unwrap();
            if v["state"] == "ok" {
                assert_eq!(v["journal"], expected, "{v}");
                assert_eq!(v["app_journal"], "partial");
                assert_eq!(v["app_unreadable"], 1);
                if logs != failure {
                    assert!(v["events"].as_array().unwrap().is_empty());
                }
            } else {
                assert_eq!(v["state"], expected);
            }
            if expected == "ok" {
                assert_eq!(v["last_observed_failure"]["reason"], "oom-kill");
                assert_eq!(v["last_observed_failure"]["current_invocation"], false);
                assert_eq!(v["Result"], "success");
                assert_eq!(v["MemoryMax"], 512);
                assert_eq!(v["NRestarts"], 3);
            }
        }
    }
}
