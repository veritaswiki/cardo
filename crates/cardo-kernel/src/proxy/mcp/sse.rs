use crate::state::RuntimeState;

pub(in crate::proxy) fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
    (0..buf.len()).find_map(|i| {
        let tail = buf.get(i..)?;
        if tail.starts_with(b"\n\n") {
            Some((i, 2))
        } else if tail.starts_with(b"\r\n\r\n") {
            Some((i, 4))
        } else {
            None
        }
    })
}

pub fn rewrite_sse_frame(rt: &RuntimeState, profile_id: &str, raw_frame: &str) -> (String, bool) {
    let normalized = raw_frame.replace("\r\n", "\n");
    let mut meta_lines = Vec::new();
    let mut data_lines = Vec::new();

    for line in normalized.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        } else if !line.is_empty() {
            meta_lines.push(line);
        }
    }

    if data_lines.is_empty() {
        return (raw_frame.to_string(), false);
    }

    let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&data_lines.join("\n")) else {
        return (raw_frame.to_string(), false);
    };

    let rewrite = rt
        .modules
        .ai_pipe()
        .rewrite_mcp_response(profile_id, json_val);
    let Ok(encoded) = serde_json::to_string(&rewrite.body) else {
        return (raw_frame.to_string(), rewrite.truncated);
    };

    let mut out = String::with_capacity(encoded.len().saturating_add(32));
    for m in meta_lines {
        out.push_str(m);
        out.push('\n');
    }
    out.push_str("data: ");
    out.push_str(&encoded);
    out.push_str("\n\n");
    (out, rewrite.truncated)
}
