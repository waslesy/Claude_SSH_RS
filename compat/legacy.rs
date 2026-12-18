use super::quote;
pub(super) fn program(op: &str) -> String {
    let (prefix, script) = match op {
        "read" => (
            "/usr/bin/python3 -I -S -c",
            concat!(
                "import os, stat, sys\n",
                include_str!("public_path.py"),
                "\n",
                include_str!("read_legacy.py")
            ),
        ),
        "reader" => (
            "exec /usr/bin/python3 -I -S -u -c",
            include_str!("reader.py"),
        ),
        "edit" => ("/usr/bin/python3 -I -c", include_str!("edit.py")),
        "download" => ("/usr/bin/python3 -I -S -c", include_str!("download.py")),
        "upload" => ("/usr/bin/python3 -I -c", include_str!("transfer.py")),
        "worker" => ("/usr/bin/python3 -I -c", include_str!("worker.py")),
        _ => unreachable!(),
    };
    format!("{prefix} {}", quote(script))
}
