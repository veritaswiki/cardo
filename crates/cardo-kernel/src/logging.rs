use cardo_core::redact::redact_text;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::sync::OnceLock;
use std::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

const SERVICE_NAME: &str = "cardo-kernel";
const REPO_NAME: &str = "cardo";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("json") => Self::Json,
            _ => Self::Text,
        }
    }

    pub fn from_env() -> Self {
        Self::parse(std::env::var("CARDO_LOG_FORMAT").ok().as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredLogEvent {
    pub ts: String,
    pub service: String,
    pub repo: String,
    pub level: String,
    pub event: String,
    pub task_id: Option<String>,
    pub latency_ms: Option<u64>,
    pub error_code: Option<String>,
}

impl StructuredLogEvent {
    pub fn new(
        level: impl Into<String>,
        event: impl Into<String>,
        task_id: Option<String>,
        latency_ms: Option<u64>,
        error_code: Option<String>,
    ) -> Self {
        Self {
            ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            service: SERVICE_NAME.to_string(),
            repo: REPO_NAME.to_string(),
            level: level.into(),
            event: event.into(),
            task_id,
            latency_ms,
            error_code,
        }
    }

    pub fn lifecycle(
        level: &str,
        event: &str,
        latency_ms: Option<u64>,
        error_code: Option<&str>,
    ) -> Self {
        let task_id = std::env::var("CARDO_TASK_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Self::new(
            level,
            event,
            task_id,
            latency_ms,
            error_code.map(str::to_string),
        )
    }
}

pub fn format_redacted_json(event: &StructuredLogEvent) -> String {
    let sanitized = StructuredLogEvent {
        ts: redact_text(&event.ts),
        service: redact_text(&event.service),
        repo: REPO_NAME.to_string(),
        level: redact_text(&event.level),
        event: redact_text(&event.event),
        task_id: event.task_id.as_deref().map(redact_text),
        latency_ms: event.latency_ms,
        error_code: event.error_code.as_deref().map(redact_text),
    };
    serde_json::to_string(&sanitized).unwrap_or_else(|_| {
        "{\"ts\":\"\",\"service\":\"cardo-kernel\",\"repo\":\"cardo\",\"level\":\"error\",\"event\":\"log_serialization_failed\",\"task_id\":null,\"latency_ms\":null,\"error_code\":\"LOG_SERIALIZATION_FAILED\"}".to_string()
    })
}

pub struct RedactingWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl RedactingWriter<io::Stderr> {
    pub fn stderr() -> Self {
        Self::new(io::stderr())
    }
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }

    fn write_redacted_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        let text = String::from_utf8_lossy(bytes);
        let redacted = redact_text(&text);
        self.inner.write_all(redacted.as_bytes())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if let Some(pos) = self.buf.iter().rposition(|&b| b == b'\n') {
            let chunk: Vec<u8> = self.buf.drain(..=pos).collect();
            self.write_redacted_bytes(&chunk)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.write_redacted_bytes(&chunk)?;
        }
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

struct RedactingStderrMakeWriter;

impl<'a> MakeWriter<'a> for RedactingStderrMakeWriter {
    type Writer = RedactingWriter<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::stderr()
    }
}

static ACTIVE_LOG_FORMAT: OnceLock<LogFormat> = OnceLock::new();

pub fn init_logging() -> LogFormat {
    let format = *ACTIVE_LOG_FORMAT.get_or_init(LogFormat::from_env);
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "cardo=info,cardo_kernel=info".into());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(RedactingStderrMakeWriter)
        .with_ansi(false)
        .try_init();
    format
}

pub fn active_log_format() -> LogFormat {
    ACTIVE_LOG_FORMAT
        .get()
        .copied()
        .unwrap_or_else(LogFormat::from_env)
}

pub fn emit_lifecycle_event(event: &StructuredLogEvent) {
    match active_log_format() {
        LogFormat::Json => {
            let mut writer = RedactingWriter::stderr();
            let line = format_redacted_json(event);
            let _ = writeln!(writer, "{line}");
            let _ = writer.flush();
        }
        LogFormat::Text => {
            let task_id = event.task_id.as_deref().unwrap_or("");
            let error_code = event.error_code.as_deref().unwrap_or("");
            let latency_ms = event.latency_ms.unwrap_or(0);
            match event.level.as_str() {
                "error" => tracing::error!(
                    service = %event.service,
                    repo = %event.repo,
                    event = %event.event,
                    task_id = %task_id,
                    latency_ms = latency_ms,
                    error_code = %error_code,
                    "lifecycle event"
                ),
                "warn" => tracing::warn!(
                    service = %event.service,
                    repo = %event.repo,
                    event = %event.event,
                    task_id = %task_id,
                    latency_ms = latency_ms,
                    error_code = %error_code,
                    "lifecycle event"
                ),
                _ => tracing::info!(
                    service = %event.service,
                    repo = %event.repo,
                    event = %event.event,
                    task_id = %task_id,
                    latency_ms = latency_ms,
                    error_code = %error_code,
                    "lifecycle event"
                ),
            }
        }
    }
}

pub fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cardo_log_format_with_text_default() {
        assert_eq!(LogFormat::parse(None), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("")), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("text")), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("unknown")), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("json")), LogFormat::Json);
        assert_eq!(LogFormat::parse(Some(" JSON ")), LogFormat::Json);
    }

    #[test]
    fn serializes_structured_event_with_required_fields_and_redaction() {
        let secret_token = format!("{}{}", "tok_live_", "0123456789abcdef0123456789");
        let event = StructuredLogEvent::new(
            "error",
            "config_validation_failed",
            Some("task-42".to_string()),
            Some(17),
            Some(format!("Authorization: Bearer {secret_token}")),
        );
        let serialized = format_redacted_json(&event);
        assert!(!serialized.contains(&secret_token));

        let parsed: serde_json::Value = match serde_json::from_str(&serialized) {
            Ok(v) => v,
            Err(e) => panic!("invalid json output: {e}"),
        };
        assert!(parsed.get("ts").and_then(|v| v.as_str()).is_some());
        assert_eq!(
            parsed.get("service").and_then(|v| v.as_str()),
            Some("cardo-kernel")
        );
        assert_eq!(parsed.get("repo").and_then(|v| v.as_str()), Some("cardo"));
        assert_eq!(parsed.get("level").and_then(|v| v.as_str()), Some("error"));
        assert_eq!(
            parsed.get("event").and_then(|v| v.as_str()),
            Some("config_validation_failed")
        );
        assert_eq!(
            parsed.get("task_id").and_then(|v| v.as_str()),
            Some("task-42")
        );
        assert_eq!(parsed.get("latency_ms").and_then(|v| v.as_u64()), Some(17));
        assert!(parsed.get("error_code").and_then(|v| v.as_str()).is_some());
    }

    #[test]
    fn redacting_writer_scrubs_credentials_across_chunks() {
        let secret = format!("{}{}", "demo_secret_", "9876543210abcdef");
        let mut sink = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut sink);
            let part_a = "request failed header=Authorization: Bearer ";
            let part_b = format!("{secret}\n");
            assert!(writer.write_all(part_a.as_bytes()).is_ok());
            assert!(writer.write_all(part_b.as_bytes()).is_ok());
            assert!(writer.flush().is_ok());
        }
        let output = String::from_utf8_lossy(&sink);
        assert!(output.contains("request failed"));
        assert!(!output.contains(&secret));
    }
}
