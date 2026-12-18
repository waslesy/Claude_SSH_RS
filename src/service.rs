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
        r#"export LC_ALL=C; unit={};
props=$(/usr/bin/systemctl show --no-pager -p LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts,MemoryCurrent,MemoryMax,EffectiveMemoryMax -- "$unit" 2>&1)
case "$props" in
 *'Access denied'*|*'Permission denied'*) echo State=permission_denied; exit 0;;
 *'LoadState=not-found'*|*'could not be found'*) echo State=not_found; exit 0;;
 *'LoadState='*) printf '%s\n' "$props";;
 *) echo State=unavailable; exit 0;;
esac
# Restrict both selection and output. Do not send MESSAGE over SSH.
/usr/bin/journalctl --system --no-pager -b -u "$unit" -n 8 -p warning -o json --output-fields=MESSAGE,PRIORITY 2>&1 | /usr/bin/awk '
/insufficient permissions|Permission denied|not seeing messages from other users/ && !/^\{{/ {{ denied=1; next }}
/^\{{/ {{ n++; msg=tolower($0); kind="warning_or_error";
 if (msg ~ /oom-kill|out of memory|oom killer|oom_kill/) kind="oom";
 else if (msg ~ /no space left/) kind="disk_full";
 else if (msg ~ /permission denied/) kind="permission_denied";
 else if (msg ~ /timed out|timeout/) kind="timeout";
 else if (msg ~ /segmentation fault|segfault/) kind="segfault";
 else if (msg ~ /failed with result|main process exited/) kind="service_exit";
 print "Event=" kind; next }}
/^-- No entries --|^No journal files were found/ {{ next }}
NF {{ failed=1 }}
END {{ print "Journal=" (denied ? "permission_denied" : failed ? "unavailable" : n ? "ok" : "no_records") }}'"#,
        crate::ssh::quote(unit)
    )
}

pub fn parse(unit: &str, bytes: &[u8]) -> Result<Value, String> {
    let mut out = json!({"service":unit,"state":"ok","events":[],"journal":"unavailable"});
    for line in String::from_utf8_lossy(bytes).lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key {
            "State" if matches!(val, "not_found" | "permission_denied" | "unavailable") => {
                return Ok(json!({"service":unit,"state":val}));
            }
            "Event"
                if matches!(
                    val,
                    "oom"
                        | "disk_full"
                        | "permission_denied"
                        | "timeout"
                        | "segfault"
                        | "service_exit"
                        | "warning_or_error"
                ) =>
            {
                let events = out["events"].as_array_mut().unwrap();
                if events.len() < 8 {
                    events.push(json!(val));
                }
            }
            "Journal"
                if matches!(
                    val,
                    "ok" | "no_records" | "permission_denied" | "unavailable"
                ) =>
            {
                out["journal"] = json!(val)
            }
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
        for (props, logs, expected) in [
            (
                "LoadState=loaded\\nResult=oom-kill\\nMemoryMax=512\\nNRestarts=3",
                r#"{"MESSAGE":"out of memory password=private"}"#,
                "ok",
            ),
            ("LoadState=loaded", "", "no_records"),
            (
                "LoadState=loaded",
                "Warning: insufficient permissions",
                "permission_denied",
            ),
            ("LoadState=not-found", "", "not_found"),
            ("Access denied", "", "permission_denied"),
        ] {
            let cmd = command("app.service")
                .replace("/usr/bin/systemctl", "fake_show")
                .replace("/usr/bin/journalctl", "fake_logs");
            let script = format!(
                "fake_show() {{ printf '%b\\n' '{}'; }}; fake_logs() {{ printf '%s\\n' '{}'; }}; {}",
                props, logs, cmd
            );
            let result = std::process::Command::new("/bin/sh")
                .args(["-c", &script])
                .output()
                .unwrap();
            assert!(result.status.success());
            assert!(!String::from_utf8_lossy(&result.stdout).contains("private"));
            let v = parse("app.service", &result.stdout).unwrap();
            if v["state"] == "ok" {
                assert_eq!(v["journal"], expected);
            } else {
                assert_eq!(v["state"], expected);
            }
            if expected == "ok" {
                assert_eq!(v["events"][0], "oom");
                assert_eq!(v["MemoryMax"], 512);
                assert_eq!(v["NRestarts"], 3);
            }
        }
    }
}
