use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

pub const INGEST_BATCH_SCHEMA: &str = "crustacian.ingest.batch.v0";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SpoolStats {
    pub queued_events: usize,
    pub disk_bytes: u64,
    pub dropped_low_priority_events: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestBatch {
    pub schema_version: String,
    pub batch_id: String,
    pub endpoint_id: String,
    pub sent_at: String,
    pub spool: SpoolStats,
    pub events: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResponse {
    pub accepted: bool,
    pub accepted_events: usize,
    pub message: String,
    pub retry_after_seconds: Option<u64>,
    pub max_batch_events: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct DeliveryReport {
    pub attempted_events: usize,
    pub delivered_events: usize,
    pub retained_events: usize,
    pub status_code: u16,
    pub transport_attempts: usize,
    pub retry_attempts: usize,
    pub retry_delay_millis: u128,
    pub retry_after_seconds: Option<u64>,
    pub next_retry_at: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub jitter: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            jitter: true,
        }
    }
}

impl RetryPolicy {
    pub fn from_env() -> io::Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> io::Result<Self> {
        let defaults = Self::default();
        let max_attempts = parse_bounded_env(
            &mut lookup,
            "CRUSTACIAN_RETRY_MAX_ATTEMPTS",
            defaults.max_attempts as u64,
            1,
            10,
        )? as usize;
        let initial_ms = parse_bounded_env(
            &mut lookup,
            "CRUSTACIAN_RETRY_INITIAL_BACKOFF_MS",
            defaults.initial_backoff.as_millis() as u64,
            100,
            60_000,
        )?;
        let max_ms = parse_bounded_env(
            &mut lookup,
            "CRUSTACIAN_RETRY_MAX_BACKOFF_MS",
            defaults.max_backoff.as_millis() as u64,
            initial_ms,
            300_000,
        )?;
        let jitter = match lookup("CRUSTACIAN_RETRY_JITTER") {
            None => defaults.jitter,
            Some(value) if value.eq_ignore_ascii_case("true") || value == "1" => true,
            Some(value) if value.eq_ignore_ascii_case("false") || value == "0" => false,
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CRUSTACIAN_RETRY_JITTER must be true, false, 1, or 0",
                ))
            }
        };
        Ok(Self {
            max_attempts,
            initial_backoff: Duration::from_millis(initial_ms),
            max_backoff: Duration::from_millis(max_ms),
            jitter,
        })
    }
}

fn parse_bounded_env(
    lookup: &mut impl FnMut(&str) -> Option<String>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> io::Result<u64> {
    match lookup(key) {
        None => Ok(default),
        Some(value) => match value.parse::<u64>() {
            Ok(number) if (min..=max).contains(&number) => Ok(number),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{key} must be between {min} and {max}"),
            )),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RetrySchedule {
    pub consecutive_failures: usize,
    pub next_attempt_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
struct HttpTarget {
    scheme: String,
    host: String,
    authority: String,
    port: u16,
    path: String,
    url: String,
}

#[derive(Debug, Clone)]
struct HttpAttempt {
    status_code: u16,
    response_body: Vec<u8>,
    attempts: usize,
    retry_attempts: usize,
    retry_delay: Duration,
}

pub fn spool_stats(spool_path: &Path) -> io::Result<SpoolStats> {
    with_spool_lock(spool_path, || spool_stats_locked(spool_path))
}

fn spool_stats_locked(spool_path: &Path) -> io::Result<SpoolStats> {
    if !spool_path.exists() {
        return Ok(SpoolStats::default());
    }

    let disk_bytes = fs::metadata(spool_path)?.len();
    let file = File::open(spool_path)?;
    let queued_events = BufReader::new(file).lines().try_fold(0, |count, line| {
        line.map(|line| count + usize::from(!line.trim().is_empty()))
    })?;

    Ok(SpoolStats {
        queued_events,
        disk_bytes,
        dropped_low_priority_events: 0,
    })
}

pub fn append_transport_event(
    spool_path: &Path,
    endpoint_id: &str,
    message: &str,
) -> io::Result<()> {
    let event = json!({
        "schema_version": "crustacian.endpoint.telemetry.v0",
        "event_id": stable_id(&format!("{endpoint_id}:{message}:{}", chrono::Utc::now().to_rfc3339())),
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "endpoint_id": endpoint_id,
        "asset_hostname": hostname(),
        "platform": std::env::consts::OS,
        "event_kind": "transport.backpressure",
        "severity": "warning",
        "classifier": "transport.backpressure",
        "confidence": 0.80,
        "actor": "local_cli",
        "auth_provider": "none",
        "lockout_recommended": false,
        "isolation_recommended": false,
        "forensic_snapshot_sha256": "",
        "evidence": message
    });

    append_spool_event(spool_path, &event.to_string())
}

/// Appends one already-serialized event under the same advisory lock used by
/// acknowledgement compaction. This prevents a successful delivery from
/// racing a producer and dropping the newly appended tail.
pub fn append_spool_event(spool_path: &Path, event: &str) -> io::Result<()> {
    with_spool_lock(spool_path, || {
        if let Some(parent) = spool_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(spool_path)?;
        writeln!(file, "{event}")?;
        file.sync_data()
    })
}

pub fn send_spool(
    spool_path: &Path,
    endpoint_id: &str,
    ingest_url: &str,
    bearer_token: Option<&str>,
    max_batch_events: usize,
) -> io::Result<DeliveryReport> {
    send_spool_with_retry(
        spool_path,
        endpoint_id,
        ingest_url,
        bearer_token,
        max_batch_events,
        &RetryPolicy::default(),
    )
}

pub fn send_spool_with_durable_retry(
    spool_path: &Path,
    retry_state_path: &Path,
    endpoint_id: &str,
    ingest_url: &str,
    bearer_token: Option<&str>,
    max_batch_events: usize,
    retry_policy: &RetryPolicy,
) -> io::Result<DeliveryReport> {
    with_delivery_lock(spool_path, || {
        send_spool_with_durable_retry_locked(
            spool_path,
            retry_state_path,
            endpoint_id,
            ingest_url,
            bearer_token,
            max_batch_events,
            retry_policy,
        )
    })
}

fn send_spool_with_durable_retry_locked(
    spool_path: &Path,
    retry_state_path: &Path,
    endpoint_id: &str,
    ingest_url: &str,
    bearer_token: Option<&str>,
    max_batch_events: usize,
    retry_policy: &RetryPolicy,
) -> io::Result<DeliveryReport> {
    let schedule = read_retry_schedule(retry_state_path)?;
    if let Some(next_attempt_at) = schedule.next_attempt_at.as_deref() {
        if retry_not_due(next_attempt_at) {
            let stats = spool_stats(spool_path)?;
            return Ok(DeliveryReport {
                attempted_events: 0,
                delivered_events: 0,
                retained_events: stats.queued_events,
                status_code: 425,
                transport_attempts: 0,
                retry_attempts: 0,
                retry_delay_millis: 0,
                retry_after_seconds: None,
                next_retry_at: Some(next_attempt_at.to_string()),
                message: format!("delivery retry paused until {next_attempt_at}"),
            });
        }
    }

    match send_spool_with_retry_locked(
        spool_path,
        endpoint_id,
        ingest_url,
        bearer_token,
        max_batch_events,
        retry_policy,
    ) {
        Ok(mut report) => {
            if report.delivered_events > 0 || !is_retryable_status(report.status_code) {
                clear_retry_schedule(retry_state_path)?;
                return Ok(report);
            }

            if report.attempted_events > 0 {
                let next_retry_at = write_next_retry_schedule(
                    retry_state_path,
                    retry_policy,
                    &schedule,
                    &report.message,
                    report.retry_after_seconds,
                )?;
                report.next_retry_at = Some(next_retry_at);
            }

            Ok(report)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ) =>
        {
            clear_retry_schedule(retry_state_path)?;
            Err(error)
        }
        Err(error) => {
            let stats = spool_stats(spool_path)?;
            let message = format!("transport delivery failed: {error}");
            let next_retry_at = write_next_retry_schedule(
                retry_state_path,
                retry_policy,
                &schedule,
                &message,
                None,
            )?;
            let _ = append_transport_event(spool_path, endpoint_id, &message);

            Ok(DeliveryReport {
                attempted_events: stats.queued_events.min(max_batch_events),
                delivered_events: 0,
                retained_events: stats.queued_events,
                status_code: 0,
                transport_attempts: retry_policy.max_attempts.max(1),
                retry_attempts: retry_policy.max_attempts.max(1).saturating_sub(1),
                retry_delay_millis: 0,
                retry_after_seconds: None,
                next_retry_at: Some(next_retry_at),
                message,
            })
        }
    }
}

pub fn send_spool_with_retry(
    spool_path: &Path,
    endpoint_id: &str,
    ingest_url: &str,
    bearer_token: Option<&str>,
    max_batch_events: usize,
    retry_policy: &RetryPolicy,
) -> io::Result<DeliveryReport> {
    with_delivery_lock(spool_path, || {
        send_spool_with_retry_locked(
            spool_path,
            endpoint_id,
            ingest_url,
            bearer_token,
            max_batch_events,
            retry_policy,
        )
    })
}

fn send_spool_with_retry_locked(
    spool_path: &Path,
    endpoint_id: &str,
    ingest_url: &str,
    bearer_token: Option<&str>,
    max_batch_events: usize,
    retry_policy: &RetryPolicy,
) -> io::Result<DeliveryReport> {
    if max_batch_events == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_batch_events must be greater than zero",
        ));
    }

    let lines = read_spool_lines(spool_path)?;
    let batch_lines: Vec<String> = lines.iter().take(max_batch_events).cloned().collect();
    let retained_before_send = lines.len().saturating_sub(batch_lines.len());
    if batch_lines.is_empty() {
        return Ok(DeliveryReport {
            attempted_events: 0,
            delivered_events: 0,
            retained_events: 0,
            status_code: 204,
            transport_attempts: 0,
            retry_attempts: 0,
            retry_delay_millis: 0,
            retry_after_seconds: None,
            next_retry_at: None,
            message: "spool is empty".to_string(),
        });
    }

    let mut events = Vec::with_capacity(batch_lines.len());
    for line in &batch_lines {
        let event = serde_json::from_str::<Value>(line).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("spool contains invalid JSON event: {error}"),
            )
        })?;
        events.push(event);
    }

    let batch = IngestBatch {
        schema_version: INGEST_BATCH_SCHEMA.to_string(),
        batch_id: stable_id(&format!(
            "{endpoint_id}:{}:{}",
            chrono::Utc::now().to_rfc3339(),
            batch_lines.len()
        )),
        endpoint_id: endpoint_id.to_string(),
        sent_at: chrono::Utc::now().to_rfc3339(),
        spool: spool_stats(spool_path)?,
        events,
    };

    validate_bearer_token(bearer_token)?;
    let target = parse_http_url(ingest_url)?;
    let body = serde_json::to_vec(&batch)?;
    let http_attempt = post_json_with_retry(&target, bearer_token, &body, retry_policy)?;
    let status_code = http_attempt.status_code;
    let response_body = http_attempt.response_body;
    let ingest_response = serde_json::from_slice::<IngestResponse>(&response_body).ok();
    let retry_after_seconds = ingest_response
        .as_ref()
        .and_then(|response| response.retry_after_seconds);

    let acknowledged = (200..300).contains(&status_code)
        && ingest_response.as_ref().is_some_and(|response| {
            response.accepted && response.accepted_events == batch_lines.len()
        });
    if acknowledged {
        remove_delivered_lines(spool_path, &batch_lines)?;
        return Ok(DeliveryReport {
            attempted_events: batch_lines.len(),
            delivered_events: batch_lines.len(),
            retained_events: retained_before_send,
            status_code,
            transport_attempts: http_attempt.attempts,
            retry_attempts: http_attempt.retry_attempts,
            retry_delay_millis: http_attempt.retry_delay.as_millis(),
            retry_after_seconds,
            next_retry_at: None,
            message: ingest_response
                .map(|response| response.message)
                .unwrap_or_else(|| "batch accepted".to_string()),
        });
    }

    if status_code == 429 {
        let message = ingest_response
            .as_ref()
            .map(|response| response.message.as_str())
            .unwrap_or("ingest backpressure active");
        let _ = append_transport_event(spool_path, endpoint_id, message);
    }

    Ok(DeliveryReport {
        attempted_events: batch_lines.len(),
        delivered_events: 0,
        retained_events: lines.len(),
        status_code,
        transport_attempts: http_attempt.attempts,
        retry_attempts: http_attempt.retry_attempts,
        retry_delay_millis: http_attempt.retry_delay.as_millis(),
        retry_after_seconds,
        next_retry_at: None,
        message: ingest_response
            .map(|response| response.message)
            .unwrap_or_else(|| "ingest rejected batch".to_string()),
    })
}

fn read_retry_schedule(retry_state_path: &Path) -> io::Result<RetrySchedule> {
    if !retry_state_path.exists() {
        return Ok(RetrySchedule::default());
    }

    let content = fs::read_to_string(retry_state_path)?;
    serde_json::from_str(&content).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("retry state contains invalid JSON: {error}"),
        )
    })
}

fn clear_retry_schedule(retry_state_path: &Path) -> io::Result<()> {
    if retry_state_path.exists() {
        fs::remove_file(retry_state_path)?;
        #[cfg(unix)]
        File::open(
            retry_state_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
        )?
        .sync_all()?;
    }
    Ok(())
}

fn write_next_retry_schedule(
    retry_state_path: &Path,
    retry_policy: &RetryPolicy,
    previous: &RetrySchedule,
    message: &str,
    retry_after_seconds: Option<u64>,
) -> io::Result<String> {
    if let Some(parent) = retry_state_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let consecutive_failures = previous.consecutive_failures.saturating_add(1);
    let delay = retry_delay_for_schedule(retry_policy, consecutive_failures, retry_after_seconds);
    let chrono_delay =
        chrono::Duration::from_std(delay).unwrap_or_else(|_| chrono::Duration::seconds(0));
    let next_retry_at = (chrono::Utc::now() + chrono_delay).to_rfc3339();
    let schedule = RetrySchedule {
        consecutive_failures,
        next_attempt_at: Some(next_retry_at.clone()),
        last_error: Some(message.to_string()),
    };
    let content = serde_json::to_string_pretty(&schedule)?;
    let parent = retry_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut replacement = tempfile::Builder::new()
        .prefix(".crustacian-retry-")
        .tempfile_in(parent)?;
    replacement.write_all(content.as_bytes())?;
    replacement.as_file().sync_all()?;
    replacement
        .persist(retry_state_path)
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(next_retry_at)
}

fn retry_not_due(next_attempt_at: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(next_attempt_at)
        .map(|value| value.with_timezone(&chrono::Utc) > chrono::Utc::now())
        .unwrap_or(false)
}

fn retry_delay_for_schedule(
    retry_policy: &RetryPolicy,
    failed_attempt: usize,
    retry_after_seconds: Option<u64>,
) -> Duration {
    if let Some(seconds) = retry_after_seconds {
        return clamp_duration(Duration::from_secs(seconds), retry_policy.max_backoff);
    }

    retry_delay_for_attempt(retry_policy, failed_attempt, None)
}

/// Accepts an entire batch only after an indexed SQLite transaction commits.
pub fn write_accepted_events(data_dir: &Path, batch: &IngestBatch) -> io::Result<usize> {
    crate::ingest_store::write_accepted_events(data_dir, batch)
}

pub fn validate_batch(batch: &IngestBatch, max_batch_events: usize) -> Result<(), String> {
    if batch.schema_version != INGEST_BATCH_SCHEMA {
        return Err(format!(
            "unsupported batch schema: {}",
            batch.schema_version
        ));
    }
    if batch.batch_id.trim().len() < 8 {
        return Err("batch_id must be at least 8 characters".to_string());
    }
    if batch.endpoint_id.trim().len() < 3 {
        return Err("endpoint_id must be at least 3 characters".to_string());
    }
    if batch.sent_at.trim().is_empty() {
        return Err("sent_at must not be empty".to_string());
    }
    if batch.events.is_empty() {
        return Err("batch contains no events".to_string());
    }
    if batch.events.len() > max_batch_events {
        return Err(format!(
            "batch contains {} events; max is {}",
            batch.events.len(),
            max_batch_events
        ));
    }

    let mut event_ids = HashSet::new();
    for event in &batch.events {
        for field in [
            "schema_version",
            "event_id",
            "timestamp",
            "endpoint_id",
            "asset_hostname",
            "platform",
            "event_kind",
            "severity",
            "classifier",
            "actor",
            "auth_provider",
            "forensic_snapshot_sha256",
            "evidence",
        ] {
            require_string_field(event, field)?;
        }
        for field in ["lockout_recommended", "isolation_recommended"] {
            require_bool_field(event, field)?;
        }

        if event.get("schema_version").and_then(Value::as_str)
            != Some("crustacian.endpoint.telemetry.v0")
        {
            return Err("event has unsupported schema_version".to_string());
        }
        let event_id = require_string_field(event, "event_id")?;
        if event_id.len() < 8 {
            return Err("event_id must be at least 8 characters".to_string());
        }
        if !event_ids.insert(event_id) {
            return Err("batch contains duplicate event_id".to_string());
        }
        if event.get("endpoint_id").and_then(Value::as_str) != Some(batch.endpoint_id.as_str()) {
            return Err("event endpoint_id does not match batch endpoint_id".to_string());
        }
        let confidence = event
            .get("confidence")
            .and_then(Value::as_f64)
            .ok_or_else(|| "event missing required numeric field: confidence".to_string())?;
        if !(0.0..=1.0).contains(&confidence) {
            return Err("event confidence must be between 0 and 1".to_string());
        }
    }

    Ok(())
}

fn require_string_field<'a>(event: &'a Value, field: &str) -> Result<&'a str, String> {
    let value = event
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("event missing required string field: {field}"))?;
    if value.trim().is_empty() && field != "forensic_snapshot_sha256" {
        return Err(format!("event string field must not be empty: {field}"));
    }
    Ok(value)
}

fn require_bool_field(event: &Value, field: &str) -> Result<(), String> {
    event
        .get(field)
        .and_then(Value::as_bool)
        .map(|_| ())
        .ok_or_else(|| format!("event missing required boolean field: {field}"))
}

fn read_spool_lines(spool_path: &Path) -> io::Result<Vec<String>> {
    with_spool_lock(spool_path, || read_spool_lines_locked(spool_path))
}

// The caller holds the producer/compaction lock for a complete file snapshot.
fn read_spool_lines_locked(spool_path: &Path) -> io::Result<Vec<String>> {
    if !spool_path.exists() {
        return Ok(Vec::new());
    }

    let file = File::open(spool_path)?;
    BufReader::new(file)
        .lines()
        .filter_map(|line| match line {
            Ok(value) if !value.trim().is_empty() => Some(Ok(value)),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn remove_delivered_lines(spool_path: &Path, delivered_lines: &[String]) -> io::Result<()> {
    with_spool_lock(spool_path, || {
        let lines = read_spool_lines_locked(spool_path)?;
        if !lines.starts_with(delivered_lines) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "spool prefix changed after delivery; retained events for safe replay",
            ));
        }
        let remaining = lines
            .into_iter()
            .skip(delivered_lines.len())
            .collect::<Vec<_>>();
        replace_spool(spool_path, &remaining)
    })
}

fn with_delivery_lock<T>(
    spool_path: &Path,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let lock_path = spool_path.with_extension("ndjson.delivery.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.lock_exclusive()?;
    let result = operation();
    let unlock_result = FileExt::unlock(&lock);
    match (result, unlock_result) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    }
}

fn with_spool_lock<T>(
    spool_path: &Path,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let lock_path = spool_path.with_extension("ndjson.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.lock_exclusive()?;
    let result = operation();
    let unlock_result = FileExt::unlock(&lock);
    match (result, unlock_result) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    }
}

fn replace_spool(spool_path: &Path, lines: &[String]) -> io::Result<()> {
    let parent = spool_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".crustacian-spool-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    for line in lines {
        writeln!(temp, "{line}")?;
    }
    temp.as_file().sync_all()?;
    temp.persist(spool_path).map_err(|error| error.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn post_json(
    target: &HttpTarget,
    bearer_token: Option<&str>,
    body: &[u8],
) -> io::Result<(u16, Vec<u8>)> {
    if target.scheme == "https" {
        return post_json_https(target, bearer_token, body);
    }

    let mut stream = TcpStream::connect((target.host.as_str(), target.port))
        .map_err(|error| transport_io_context("connect to ingest", error))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .map_err(|error| transport_io_context("set write timeout", error))?;

    let auth_header = bearer_token
        .filter(|token| !token.trim().is_empty())
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();

    write!(
        stream,
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
        target.path,
        target.authority,
        auth_header,
        body.len()
    )?;
    stream.write_all(body)?;
    // Configure read mode before half-closing. XNU rejects socket-option
    // changes once our write half and the peer's write half have both closed.
    stream
        .set_nonblocking(true)
        .map_err(|error| transport_io_context("prepare bounded response reads", error))?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|error| transport_io_context("finish ingest request", error))?;

    read_http_response(&mut stream, Duration::from_secs(15))
}

// The socket is already nonblocking. Keep the deadline in userspace instead
// of updating SO_RCVTIMEO after each read; FIN may arrive at any point.
fn read_http_response(reader: &mut impl Read, budget: Duration) -> io::Result<(u16, Vec<u8>)> {
    let deadline = Instant::now() + budget;
    let mut response = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "ingest response deadline exceeded")
            })?;
        let count = match reader.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(remaining.min(Duration::from_millis(5)));
                continue;
            }
            Err(error) => return Err(transport_io_context("read ingest response", error)),
        };
        if count == 0 {
            break;
        }
        if response.len() + count > MAX_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ingest response exceeds 64 KiB",
            ));
        }
        response.extend_from_slice(&buffer[..count]);
    }
    parse_http_response(&response)
}

fn transport_io_context(operation: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{operation}: {error}"))
}

fn post_json_https(
    target: &HttpTarget,
    bearer_token: Option<&str>,
    body: &[u8],
) -> io::Result<(u16, Vec<u8>)> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none());
    if let Ok(path) = std::env::var("CRUSTACIAN_INGEST_CA_PEM") {
        let pem = fs::read(path)?;
        builder = builder
            .add_root_certificate(reqwest::Certificate::from_pem(&pem).map_err(io::Error::other)?);
    }
    if let (Ok(cert_path), Ok(key_path)) = (
        std::env::var("CRUSTACIAN_CLIENT_CERT_PEM"),
        std::env::var("CRUSTACIAN_CLIENT_KEY_PEM"),
    ) {
        let cert = fs::read(cert_path)?;
        let key = fs::read(key_path)?;
        builder = builder
            .identity(reqwest::Identity::from_pkcs8_pem(&cert, &key).map_err(io::Error::other)?);
    }
    let client = builder.build().map_err(io::Error::other)?;
    let mut request = client
        .post(&target.url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_vec());

    if let Some(token) = bearer_token.filter(|token| !token.trim().is_empty()) {
        request = request.bearer_auth(token);
    }

    let response = request.send().map_err(io::Error::other)?;
    let status_code = response.status().as_u16();
    let mut response_body = Vec::new();
    response
        .take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut response_body)?;
    if response_body.len() > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ingest response exceeds 64 KiB",
        ));
    }
    Ok((status_code, response_body))
}

fn post_json_with_retry(
    target: &HttpTarget,
    bearer_token: Option<&str>,
    body: &[u8],
    policy: &RetryPolicy,
) -> io::Result<HttpAttempt> {
    let max_attempts = policy.max_attempts.max(1);
    let mut attempts = 0;
    let mut retry_delay = Duration::ZERO;

    loop {
        attempts += 1;
        match post_json(target, bearer_token, body) {
            Ok((status_code, response_body)) => {
                if !is_retryable_status(status_code) || attempts >= max_attempts {
                    return Ok(HttpAttempt {
                        status_code,
                        response_body,
                        attempts,
                        retry_attempts: attempts.saturating_sub(1),
                        retry_delay,
                    });
                }

                let ingest_response = serde_json::from_slice::<IngestResponse>(&response_body).ok();
                let delay = retry_delay_for_attempt(policy, attempts, ingest_response.as_ref());
                retry_delay += delay;
                thread::sleep(delay);
            }
            Err(error) => {
                if attempts >= max_attempts {
                    return Err(error);
                }

                let delay = retry_delay_for_attempt(policy, attempts, None);
                retry_delay += delay;
                thread::sleep(delay);
            }
        }
    }
}

fn is_retryable_status(status_code: u16) -> bool {
    status_code == 408 || status_code == 429 || (500..600).contains(&status_code)
}

fn retry_delay_for_attempt(
    policy: &RetryPolicy,
    failed_attempt: usize,
    ingest_response: Option<&IngestResponse>,
) -> Duration {
    if let Some(seconds) = ingest_response.and_then(|response| response.retry_after_seconds) {
        return clamp_duration(Duration::from_secs(seconds), policy.max_backoff);
    }

    let backoff = exponential_backoff(policy.initial_backoff, policy.max_backoff, failed_attempt);
    if policy.jitter {
        jitter_duration(backoff)
    } else {
        backoff
    }
}

fn exponential_backoff(initial: Duration, max: Duration, failed_attempt: usize) -> Duration {
    if initial.is_zero() {
        return Duration::ZERO;
    }

    let shift = failed_attempt.saturating_sub(1).min(31) as u32;
    let multiplier = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
    clamp_duration(initial.saturating_mul(multiplier), max)
}

fn jitter_duration(max_delay: Duration) -> Duration {
    if max_delay.is_zero() {
        return Duration::ZERO;
    }

    let max_millis = max_delay.as_millis();
    let jitter_millis = pseudo_random_u128() % (max_millis + 1);
    Duration::from_millis(jitter_millis.min(u64::MAX as u128) as u64)
}

fn pseudo_random_u128() -> u128 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let seed = nanos ^ ((std::process::id() as u128) << 32);
    let mut value = seed ^ (seed << 13);
    value ^= value >> 7;
    value ^ (value << 17)
}

fn clamp_duration(value: Duration, max: Duration) -> Duration {
    if value > max {
        max
    } else {
        value
    }
}

fn parse_http_url(url: &str) -> io::Result<HttpTarget> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ingest URL"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported ingest URL",
        ));
    }
    let parsed_host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ingest URL host is empty"))?;
    // url::Url includes brackets in host_str() for IPv6. Socket APIs require
    // the address without brackets; the HTTP URL needs exactly one pair.
    let parsed_host = parsed_host.trim_start_matches('[').trim_end_matches(']');
    if parsed.scheme() == "http" && !matches!(parsed_host, "localhost" | "127.0.0.1" | "::1") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote ingest requires HTTPS",
        ));
    }
    let scheme = parsed.scheme().to_string();
    let host = parsed_host.to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ingest URL port"))?;
    let path = if parsed.path() == "/" {
        "/v1/ingest".to_string()
    } else {
        parsed.path().to_string()
    };
    let bracketed_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_port = parsed.port().map_or(bracketed_host.clone(), |explicit| {
        format!("{bracketed_host}:{explicit}")
    });
    let normalized_url = format!("{scheme}://{host_port}{path}");

    Ok(HttpTarget {
        scheme,
        host,
        authority: host_port,
        port,
        path,
        url: normalized_url,
    })
}

fn validate_bearer_token(token: Option<&str>) -> io::Result<()> {
    if token.is_some_and(|value| value.bytes().any(|b| !b.is_ascii() || b.is_ascii_control())) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bearer token contains invalid header bytes",
        ));
    }
    Ok(())
}

fn parse_http_response(response: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or incomplete HTTP response",
        )
    };
    let header_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(invalid)?;
    if header_end > MAX_RESPONSE_HEADER_BYTES || response.len() > MAX_RESPONSE_BYTES {
        return Err(invalid());
    }
    let headers = std::str::from_utf8(&response[..header_end]).map_err(|_| invalid())?;
    if !headers.is_ascii() {
        return Err(invalid());
    }
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().ok_or_else(invalid)?;
    if status_line.bytes().any(|b| b.is_ascii_control()) {
        return Err(invalid());
    }
    let status = status_line.splitn(3, ' ').collect::<Vec<_>>();
    if status.len() != 3
        || !matches!(status[0], "HTTP/1.0" | "HTTP/1.1")
        || status[1].len() != 3
        || !status[1].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let status_code = status[1].parse::<u16>().map_err(|_| invalid())?;
    if !(100..=599).contains(&status_code) {
        return Err(invalid());
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(invalid());
        }
        // The local ingest server uses Content-Length. Do not interpret an
        // ambiguous/chunked response as an acknowledgement and delete evidence.
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid());
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            length = Some(value.parse::<usize>().map_err(|_| invalid())?);
        }
    }
    let body = &response[header_end + 4..];
    if length != Some(body.len()) {
        return Err(invalid());
    }
    Ok((status_code, body.to_vec()))
}

fn stable_id(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).take(16).collect()
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("unknown-host"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn response_framing_must_be_complete_and_unambiguous() {
        assert_eq!(
            parse_http_response(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}").unwrap(),
            (202, b"{}".to_vec())
        );
        for response in [
            "HTTP/1.1 202 Accepted\r\nContent-Length: 3\r\n\r\n{}",
            "HTTP/1.1 202 Accepted\r\nContent-Length: 1\r\n\r\n{}",
            "HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 202 Accepted\r\n\r\n{}",
            "NOTHTTP 202 Accepted\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 202 Accepted\nInjected: yes\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 202\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            assert!(
                parse_http_response(response.as_bytes()).is_err(),
                "{response}"
            );
        }
    }

    #[test]
    fn ipv6_loopback_url_is_normalized_once() {
        let target = parse_http_url("http://[::1]:8080/v1/ingest").unwrap();
        assert_eq!(target.host, "::1");
        assert_eq!(target.authority, "[::1]:8080");
        assert_eq!(target.url, "http://[::1]:8080/v1/ingest");
        assert!(parse_http_url("http://[2001:db8::1]/v1/ingest").is_err());
    }

    #[test]
    fn loopback_request_preserves_nondefault_port_in_host_header() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).unwrap();
            assert!(request.contains(&format!("\r\nHost: {address}\r\n")));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });
        let target = parse_http_url(&format!("http://{address}/v1/ingest")).unwrap();
        assert_eq!(
            post_json(&target, None, b"{}").unwrap(),
            (200, b"{}".to_vec())
        );
        server.join().unwrap();
    }

    #[test]
    fn response_is_read_after_both_tcp_write_halves_close() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.set_nonblocking(true).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        // Join before reading so the peer's response and FIN have both been
        // issued. Changing SO_RCVTIMEO here fails on macOS with EINVAL.
        thread::spawn(move || {
            let mut request = Vec::new();
            server.read_to_end(&mut request).unwrap();
            server
                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
            server.shutdown(Shutdown::Write).unwrap();
        })
        .join()
        .unwrap();
        assert_eq!(
            read_http_response(&mut client, Duration::from_secs(2)).unwrap(),
            (202, b"{}".to_vec())
        );
    }

    #[test]
    fn trickled_response_cannot_renew_the_whole_response_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.set_nonblocking(true).unwrap();
        let writer = thread::spawn(move || {
            for _ in 0..30 {
                if server.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let error = read_http_response(&mut client, Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(client);
        writer.join().unwrap();
    }

    #[test]
    fn response_reader_bounds_bytes_and_rechecks_deadline_after_interruption() {
        let mut oversized = io::Cursor::new(vec![b'x'; MAX_RESPONSE_BYTES + 1]);
        assert_eq!(
            read_http_response(&mut oversized, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        struct Interrupted;
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
        assert_eq!(
            read_http_response(&mut Interrupted, Duration::from_millis(5))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn credentials_cannot_inject_http_headers() {
        assert!(validate_bearer_token(Some("token\r\nInjected: yes")).is_err());
        assert!(validate_bearer_token(Some("token\0")).is_err());
        assert!(validate_bearer_token(Some("valid-token")).is_ok());
    }

    #[test]
    fn invalid_acknowledgement_framing_retains_durable_spool() {
        for malformed_status in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let spool = dir.path().join("spool.ndjson");
            append_spool_event(&spool, &valid_test_batch().events[0].to_string()).unwrap();
            let before = fs::read(&spool).unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).unwrap();
                let body = r#"{"accepted":true,"accepted_events":1,"message":"ok","retry_after_seconds":null,"max_batch_events":100}"#;
                let reason = if malformed_status {
                    "Accepted\nInjected: yes"
                } else {
                    "Accepted"
                };
                let length = body.len() + if malformed_status { 0 } else { 10 };
                write!(
                    stream,
                    "HTTP/1.1 202 {reason}\r\nContent-Length: {length}\r\n\r\n{body}"
                )
                .unwrap();
            });
            let result = send_spool_with_retry(
                &spool,
                "endpoint-1",
                &format!("http://{address}/v1/ingest"),
                None,
                100,
                &RetryPolicy {
                    max_attempts: 1,
                    ..RetryPolicy::default()
                },
            );
            server.join().unwrap();
            assert!(result.is_err());
            assert_eq!(fs::read(&spool).unwrap(), before);
        }
    }

    #[test]
    fn retry_configuration_enforces_bounded_explicit_values() {
        let policy = RetryPolicy::from_lookup(|key| match key {
            "CRUSTACIAN_RETRY_MAX_ATTEMPTS" => Some("6".into()),
            "CRUSTACIAN_RETRY_INITIAL_BACKOFF_MS" => Some("500".into()),
            "CRUSTACIAN_RETRY_MAX_BACKOFF_MS" => Some("5000".into()),
            "CRUSTACIAN_RETRY_JITTER" => Some("false".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(policy.max_attempts, 6);
        assert_eq!(policy.initial_backoff, Duration::from_millis(500));
        assert_eq!(policy.max_backoff, Duration::from_secs(5));
        assert!(!policy.jitter);
        assert!(RetryPolicy::from_lookup(
            |key| (key == "CRUSTACIAN_RETRY_MAX_ATTEMPTS").then(|| "0".into())
        )
        .is_err());
        assert!(RetryPolicy::from_lookup(
            |key| (key == "CRUSTACIAN_RETRY_JITTER").then(|| "maybe".into())
        )
        .is_err());
    }

    #[test]
    fn incomplete_success_acknowledgement_retains_spool() {
        let dir = test_temp_dir("partial-ack");
        fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.ndjson");
        append_spool_event(&spool_path, &valid_test_batch().events[0].to_string()).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            let body = r#"{"accepted":true,"accepted_events":0,"message":"partial","retry_after_seconds":null,"max_batch_events":100}"#;
            write!(
                stream,
                "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let report = send_spool_with_retry(
            &spool_path,
            "endpoint-1",
            &format!("http://{address}/v1/ingest"),
            None,
            100,
            &RetryPolicy {
                max_attempts: 1,
                ..RetryPolicy::default()
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(report.status_code, 202);
        assert_eq!(report.delivered_events, 0);
        assert_eq!(spool_stats(&spool_path).unwrap().queued_events, 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn durable_sender_uses_configured_immediate_attempts() {
        let dir = test_temp_dir("configured-retries");
        fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.ndjson");
        let retry_path = dir.join("retry.json");
        append_spool_event(&spool_path, &valid_test_batch().events[0].to_string()).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (status, accepted) in [(503, false), (202, true)] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).unwrap();
                let body = format!(
                    r#"{{"accepted":{accepted},"accepted_events":{},"message":"test","retry_after_seconds":null,"max_batch_events":100}}"#,
                    usize::from(accepted)
                );
                write!(stream, "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let report = send_spool_with_durable_retry(
            &spool_path,
            &retry_path,
            "endpoint-1",
            &format!("http://{address}/v1/ingest"),
            None,
            100,
            &RetryPolicy {
                max_attempts: 2,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                jitter: false,
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(report.transport_attempts, 2);
        assert_eq!(report.delivered_events, 1);
        assert!(!retry_path.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ingest_replay_deduplicates_durable_event_ids() {
        let dir = test_temp_dir("ingest-replay");
        let mut batch = valid_test_batch();
        assert_eq!(write_accepted_events(&dir, &batch).unwrap(), 1);
        assert_eq!(write_accepted_events(&dir, &batch).unwrap(), 0);
        batch.events[0]["event_id"] = json!("event-0002");
        assert_eq!(write_accepted_events(&dir, &batch).unwrap(), 1);
        let mut other_endpoint = valid_test_batch();
        other_endpoint.endpoint_id = "endpoint-2".to_string();
        other_endpoint.events[0]["endpoint_id"] = json!("endpoint-2");
        assert_eq!(write_accepted_events(&dir, &other_endpoint).unwrap(), 1);
        assert_eq!(crate::ingest_store::event_count(&dir).unwrap(), 3);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ingest_requires_explicit_legacy_import() {
        let dir = test_temp_dir("ingest-tail");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("telemetry.ndjson"),
            b"{\"endpoint_id\":\"endpoint-1\",\"event_id\":\"older-event\"}\n{\"event_id\":",
        )
        .unwrap();
        assert!(write_accepted_events(&dir, &valid_test_batch()).is_err());
        let stats = crate::ingest_store::import_legacy(&dir, false).unwrap();
        assert_eq!(stats.malformed, 1);
        assert!(!dir.join("telemetry.sqlite3").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_event_ids_in_one_batch_are_rejected() {
        let mut batch = valid_test_batch();
        batch.events.push(batch.events[0].clone());
        assert_eq!(
            validate_batch(&batch, 10),
            Err("batch contains duplicate event_id".to_string())
        );
    }

    #[test]
    fn parses_http_url_with_default_path() {
        let target = parse_http_url("http://127.0.0.1:8080").unwrap();
        assert_eq!(target.scheme, "http");
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8080);
        assert_eq!(target.path, "/v1/ingest");
        assert_eq!(target.url, "http://127.0.0.1:8080/v1/ingest");
    }

    #[test]
    fn parses_https_url_with_default_path() {
        let target = parse_http_url("https://ingest.example.com").unwrap();
        assert_eq!(target.scheme, "https");
        assert_eq!(target.host, "ingest.example.com");
        assert_eq!(target.port, 443);
        assert_eq!(target.path, "/v1/ingest");
        assert_eq!(target.url, "https://ingest.example.com/v1/ingest");
    }

    #[test]
    fn rejects_unsupported_ingest_url_scheme() {
        assert!(parse_http_url("ftp://example.com").is_err());
        assert!(parse_http_url("http://ingest.example.com/v1/ingest").is_err());
        assert!(parse_http_url("https://user:secret@ingest.example.com/v1/ingest").is_err());
    }

    #[test]
    fn validates_matching_batch() {
        let batch = valid_test_batch();

        assert!(validate_batch(&batch, 10).is_ok());
    }

    #[test]
    fn rejects_event_missing_schema_required_field() {
        let mut batch = valid_test_batch();
        batch.events[0]
            .as_object_mut()
            .unwrap()
            .remove("asset_hostname");

        assert_eq!(
            validate_batch(&batch, 10),
            Err("event missing required string field: asset_hostname".to_string())
        );
    }

    #[test]
    fn rejects_confidence_outside_schema_range() {
        let mut batch = valid_test_batch();
        batch.events[0]["confidence"] = json!(1.5);

        assert_eq!(
            validate_batch(&batch, 10),
            Err("event confidence must be between 0 and 1".to_string())
        );
    }

    #[test]
    fn rejects_mismatched_event_endpoint_id() {
        let mut batch = valid_test_batch();
        batch.events[0]["endpoint_id"] = json!("endpoint-2");

        assert_eq!(
            validate_batch(&batch, 10),
            Err("event endpoint_id does not match batch endpoint_id".to_string())
        );
    }

    #[test]
    fn computes_bounded_exponential_backoff() {
        let initial = Duration::from_secs(2);
        let max = Duration::from_secs(10);

        assert_eq!(exponential_backoff(initial, max, 1), Duration::from_secs(2));
        assert_eq!(exponential_backoff(initial, max, 2), Duration::from_secs(4));
        assert_eq!(
            exponential_backoff(initial, max, 4),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn retry_schedule_replacement_preserves_an_open_previous_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("retry.json");
        let policy = RetryPolicy::default();
        write_next_retry_schedule(&path, &policy, &RetrySchedule::default(), "first", None)
            .unwrap();
        let previous_bytes = fs::read(&path).unwrap();
        let mut previous_reader = File::open(&path).unwrap();
        let previous = read_retry_schedule(&path).unwrap();
        write_next_retry_schedule(&path, &policy, &previous, "second", None).unwrap();
        let mut observed = Vec::new();
        previous_reader.read_to_end(&mut observed).unwrap();
        assert_eq!(
            observed, previous_bytes,
            "readers must never observe an in-place schedule overwrite"
        );
        let current = read_retry_schedule(&path).unwrap();
        assert_eq!(current.consecutive_failures, 2);
        assert_eq!(current.last_error.as_deref(), Some("second"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        clear_retry_schedule(&path).unwrap();
        assert!(!path.exists());
        clear_retry_schedule(&path).unwrap();
    }

    #[test]
    fn retry_after_hint_is_capped_by_policy() {
        let policy = RetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            jitter: false,
        };
        let response = IngestResponse {
            accepted: false,
            accepted_events: 0,
            message: "retry later".to_string(),
            retry_after_seconds: Some(60),
            max_batch_events: Some(100),
        };

        assert_eq!(
            retry_delay_for_attempt(&policy, 1, Some(&response)),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn durable_schedule_honors_retry_after_hint_with_cap() {
        let policy = RetryPolicy {
            max_attempts: 1,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(10),
            jitter: false,
        };

        assert_eq!(
            retry_delay_for_schedule(&policy, 3, Some(60)),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn classifies_transient_http_statuses() {
        assert!(is_retryable_status(408));
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(503));
        assert!(!is_retryable_status(400));
        assert!(!is_retryable_status(202));
    }

    #[test]
    fn durable_retry_state_pauses_delivery_until_next_attempt() {
        let dir = test_temp_dir("durable-retry-pauses");
        fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.ndjson");
        let retry_state_path = dir.join("spool-retry.json");
        fs::write(&spool_path, "{}\n").unwrap();
        let next_attempt_at = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();
        let schedule = RetrySchedule {
            consecutive_failures: 2,
            next_attempt_at: Some(next_attempt_at.clone()),
            last_error: Some("previous failure".to_string()),
        };
        fs::write(
            &retry_state_path,
            serde_json::to_string_pretty(&schedule).unwrap(),
        )
        .unwrap();

        let report = send_spool_with_durable_retry(
            &spool_path,
            &retry_state_path,
            "endpoint-1",
            "http://127.0.0.1:8080/v1/ingest",
            None,
            100,
            &RetryPolicy::default(),
        )
        .unwrap();

        assert_eq!(report.status_code, 425);
        assert_eq!(report.attempted_events, 0);
        assert_eq!(report.retained_events, 1);
        assert_eq!(report.next_retry_at, Some(next_attempt_at));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn spool_readers_wait_for_an_in_progress_append() {
        use std::sync::mpsc;
        for stats_only in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let spool = dir.path().join("spool.ndjson");
            let lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(spool.with_extension("ndjson.lock"))
                .unwrap();
            lock.lock_exclusive().unwrap();
            fs::write(&spool, r#"{"event":"#).unwrap();
            let (started_tx, started_rx) = mpsc::channel();
            let (result_tx, result_rx) = mpsc::channel();
            let reader_path = spool.clone();
            let reader = thread::spawn(move || {
                started_tx.send(()).unwrap();
                let result = if stats_only {
                    spool_stats(&reader_path).map(|stats| stats.queued_events)
                } else {
                    read_spool_lines(&reader_path).and_then(|lines| {
                        for line in &lines {
                            serde_json::from_str::<Value>(line)?;
                        }
                        Ok(lines.len())
                    })
                };
                result_tx.send(result).unwrap();
            });
            started_rx.recv().unwrap();
            assert!(matches!(
                result_rx.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            fs::write(&spool, "{\"event\":1}\n").unwrap();
            FileExt::unlock(&lock).unwrap();
            assert_eq!(
                result_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .unwrap(),
                1
            );
            reader.join().unwrap();
        }
    }

    #[test]
    fn spool_stats_reports_corrupt_utf8_instead_of_silent_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let spool = dir.path().join("spool.ndjson");
        fs::write(&spool, b"{}\n\xff\n{}\n").unwrap();
        assert_eq!(
            spool_stats(&spool).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn acknowledged_prefix_is_replaced_durably_without_losing_tail() {
        let dir = test_temp_dir("atomic-spool-compaction");
        fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.ndjson");
        append_spool_event(&spool_path, r#"{"event":1}"#).unwrap();
        append_spool_event(&spool_path, r#"{"event":2}"#).unwrap();
        append_spool_event(&spool_path, r#"{"event":3}"#).unwrap();

        remove_delivered_lines(
            &spool_path,
            &[r#"{"event":1}"#.into(), r#"{"event":2}"#.into()],
        )
        .unwrap();

        assert_eq!(
            read_spool_lines(&spool_path).unwrap(),
            vec![r#"{"event":3}"#]
        );
        assert!(fs::read_dir(&dir).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn changed_spool_prefix_is_retained_for_replay() {
        let dir = test_temp_dir("changed-prefix");
        fs::create_dir_all(&dir).unwrap();
        let spool_path = dir.join("spool.ndjson");
        append_spool_event(&spool_path, r#"{"event":1}"#).unwrap();
        append_spool_event(&spool_path, r#"{"event":2}"#).unwrap();
        let error = remove_delivered_lines(&spool_path, &[r#"{"event":0}"#.into()]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(spool_stats(&spool_path).unwrap().queued_events, 2);
        let _ = fs::remove_dir_all(dir);
    }

    fn test_temp_dir(name: &str) -> PathBuf {
        let unique = format!(
            "crustacian-{name}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        std::env::temp_dir().join(unique)
    }

    fn valid_test_batch() -> IngestBatch {
        IngestBatch {
            schema_version: INGEST_BATCH_SCHEMA.to_string(),
            batch_id: "batch-0001".to_string(),
            endpoint_id: "endpoint-1".to_string(),
            sent_at: chrono::Utc::now().to_rfc3339(),
            spool: SpoolStats::default(),
            events: vec![json!({
                "schema_version": "crustacian.endpoint.telemetry.v0",
                "event_id": "event-0001",
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "endpoint_id": "endpoint-1",
                "asset_hostname": "workstation-1",
                "platform": "linux",
                "event_kind": "agent.health",
                "severity": "informational",
                "classifier": "agent.health",
                "confidence": 0.99,
                "actor": "unit_test",
                "auth_provider": "none",
                "lockout_recommended": false,
                "isolation_recommended": false,
                "forensic_snapshot_sha256": "",
                "evidence": "ok"
            })],
        }
    }
}
