//! Fold only successive percent refreshes with the same fixed label and a bare CR.
//! All slices borrow the retained stream. Ordinary and CRLF lines are copied verbatim.
pub(super) fn fold(raw: &[u8], preview: &mut Vec<u8>, cap: usize) -> bool {
    if !raw.contains(&b'\r') {
        return false;
    }
    let mut copied = 0;
    let mut previous = None;
    let mut changed = false;
    let mut start = 0;
    for (i, &ch) in raw.iter().enumerate() {
        if ch != b'\r' && ch != b'\n' {
            continue;
        }
        let label = if ch == b'\r' && raw.get(i + 1).is_some_and(|&b| b != b'\n') {
            percent(&raw[start..i])
        } else {
            None
        };
        if let (Some((old, old_label)), Some(label)) = (previous, label)
            && old_label == label
        {
            if !changed {
                preview.clear();
                changed = true;
            }
            append(preview, &raw[copied..old], cap);
            copied = start;
        }
        previous = label.map(|label| (start, label));
        start = i + 1;
    }
    if changed {
        append(preview, &raw[copied..], cap);
    }
    changed
}
fn append(out: &mut Vec<u8>, bytes: &[u8], cap: usize) {
    out.extend_from_slice(&bytes[..bytes.len().min(cap - out.len())]);
}
fn percent(line: &[u8]) -> Option<&[u8]> {
    if line.len() > 64 {
        return None;
    }
    let body = line.trim_ascii().strip_suffix(b"%")?;
    let digits = body
        .iter()
        .rposition(|b| !b.is_ascii_digit())
        .map_or(0, |i| i + 1);
    let (label, n) = body.split_at(digits);
    if !matches!(label, b"" | b"Progress: " | b"Downloading " | b"Uploading ")
        || n.is_empty()
        || n.len() > 3
        || (n.len() == 3 && n != b"100")
    {
        return None;
    }
    Some(label)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        for raw in [
            b"95%\r\n96%\r\n".as_slice(),
            b"error 54%\rerror 56%\r!",
            b"{\"x\":\"20%\"}\n",
            b"100%\r",
            b"10%\rWARN\r20%\r\n",
        ] {
            let mut v = raw.to_vec();
            assert!(!fold(raw, &mut v, 6144));
            assert_eq!(v, raw);
        }
        let raw = b"1%\r2%\rWARN\n3%\r4%\rfinished\n";
        let mut v = vec![];
        assert!(fold(raw, &mut v, 6144));
        assert_eq!(v, b"2%\rWARN\n4%\rfinished\n");
    }
}
