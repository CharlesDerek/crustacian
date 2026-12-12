use std::collections::HashMap;
use std::env;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crustacian::edr_transport::{
    validate_batch, write_accepted_events, IngestBatch, IngestResponse,
};

const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
static ACCEPTED: AtomicU64 = AtomicU64::new(0);
static DUPLICATE: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
static MALFORMED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct ServerConfig {
    bind: String,
    data_dir: PathBuf,
    max_batch_events: usize,
    max_in_flight: usize,
    retry_after_seconds: u64,
    bearer_token: Option<String>,
    endpoint_tokens: Option<Arc<HashMap<String, String>>>,
}

fn main() -> io::Result<()> {
    let args = env::args().collect::<Vec<_>>();
    if args.get(1).map(String::as_str) == Some("--import-legacy") {
        let dir = args.get(2).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: crustacian-ingest --import-legacy DATA_DIR [--dry-run]",
            )
        })?;
        let dry_run = args.iter().any(|arg| arg == "--dry-run");
        let stats = crustacian::ingest_store::import_legacy(std::path::Path::new(dir), dry_run)?;
        println!("{}", serde_json::to_string(&stats)?);
        if stats.malformed > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy telemetry contains malformed entries; no events imported",
            ));
        }
        return Ok(());
    }
    let config = parse_args()?;
    let listener = TcpListener::bind(&config.bind)?;
    println!("Crustacian ingest server listening on {}", config.bind);

    let in_flight = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = stream?;
        if let Err(error) = dispatch_connection(stream, config.clone(), Arc::clone(&in_flight)) {
            eprintln!("ingest admission failed: {error}");
        }
    }

    Ok(())
}

fn parse_args() -> io::Result<ServerConfig> {
    let mut bind =
        env::var("CRUSTACIAN_INGEST_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let mut data_dir = env::var("CRUSTACIAN_INGEST_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("target/crustacian-ingest"));
    let mut max_batch_events = env::var("CRUSTACIAN_INGEST_MAX_BATCH")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000);
    let mut max_in_flight = env::var("CRUSTACIAN_INGEST_MAX_IN_FLIGHT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(32);
    let mut retry_after_seconds = env::var("CRUSTACIAN_INGEST_RETRY_AFTER")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10);
    let mut bearer_token = env::var("CRUSTACIAN_INGEST_TOKEN")
        .ok()
        .and_then(non_empty_string);
    let mut endpoint_tokens_file = env::var("CRUSTACIAN_ENDPOINT_TOKENS_FILE").ok();

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => bind = args.next().unwrap_or(bind),
            "--data-dir" => data_dir = args.next().map(PathBuf::from).unwrap_or(data_dir),
            "--max-batch-events" => {
                max_batch_events = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(max_batch_events);
            }
            "--max-in-flight" => {
                max_in_flight = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(max_in_flight);
            }
            "--retry-after-seconds" => {
                retry_after_seconds = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(retry_after_seconds);
            }
            "--bearer-token" => {
                bearer_token = Some(args.next().and_then(non_empty_string).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--bearer-token requires a nonempty value",
                    )
                })?);
            }
            "--endpoint-tokens-file" => {
                endpoint_tokens_file = Some(
                    args.next()
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "--endpoint-tokens-file requires a path",
                            )
                        })?,
                )
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown ingest option",
                ))
            }
        }
    }

    let address: std::net::SocketAddr = bind.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "bind must be a numeric socket address",
        )
    })?;
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ingest must bind to loopback behind a TLS reverse proxy",
        ));
    }
    if bearer_token.is_some() && endpoint_tokens_file.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "choose shared token or endpoint token file",
        ));
    }
    let endpoint_tokens = endpoint_tokens_file
        .map(|path| -> io::Result<Arc<HashMap<String, String>>> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if std::fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "endpoint token file must be owner-only",
                    ));
                }
            }
            let bytes = std::fs::read(path)?;
            let tokens: HashMap<String, String> = serde_json::from_slice(&bytes)?;
            let unique = tokens
                .values()
                .collect::<std::collections::HashSet<_>>()
                .len()
                == tokens.len();
            if tokens.is_empty()
                || !unique
                || tokens
                    .iter()
                    .any(|(id, token)| id.len() < 3 || token.len() < 32 || token.trim() != token)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "endpoint token file needs nonempty IDs and tokens of at least 32 bytes",
                ));
            }
            Ok(Arc::new(tokens))
        })
        .transpose()?;
    Ok(ServerConfig {
        bind,
        data_dir,
        max_batch_events,
        max_in_flight,
        retry_after_seconds,
        bearer_token,
        endpoint_tokens,
    })
}

// Reserve a slot before creating a worker. Rejected peers never get a thread;
// their small backpressure response has a separate, short write budget.
fn dispatch_connection(
    mut stream: TcpStream,
    config: ServerConfig,
    in_flight: Arc<AtomicUsize>,
) -> io::Result<Option<thread::JoinHandle<()>>> {
    let Some(guard) = InFlightGuard::try_acquire(Arc::clone(&in_flight), config.max_in_flight)
    else {
        stream.set_write_timeout(Some(Duration::from_millis(250)))?;
        let response = IngestResponse {
            accepted: false,
            accepted_events: 0,
            message: "ingest backpressure active".to_string(),
            retry_after_seconds: Some(config.retry_after_seconds),
            max_batch_events: Some(config.max_batch_events),
        };
        write_json_response(&mut stream, 429, &response)?;
        return Ok(None);
    };
    thread::Builder::new()
        .name("crustacian-ingest".into())
        .spawn(move || {
            if let Err(error) = handle_connection(stream, config, guard) {
                eprintln!("ingest connection failed: {error}");
            }
        })
        .map(Some)
}

fn handle_connection(
    mut stream: TcpStream,
    config: ServerConfig,
    guard: InFlightGuard,
) -> io::Result<()> {
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let in_flight = &guard.in_flight;

    let request = match read_http_request(&mut stream) {
        Ok(request) => request,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            MALFORMED.fetch_add(1, Ordering::Relaxed);
            let status = if error.to_string().contains("body exceeds") {
                413
            } else {
                400
            };
            let response = IngestResponse {
                accepted: false,
                accepted_events: 0,
                message: error.to_string(),
                retry_after_seconds: None,
                max_batch_events: Some(config.max_batch_events),
            };
            return write_json_response(&mut stream, status, &response);
        }
        Err(error) => return Err(error),
    };
    let request_text = String::from_utf8_lossy(&request);
    let request_line = request_text.lines().next().unwrap_or_default();

    if request_line.starts_with("GET /health ") {
        let store = crustacian::ingest_store::event_count(&config.data_dir);
        let body = serde_json::json!({
            "status": if store.is_ok() { "ok" } else { "degraded" },
            "durable_events": store.as_ref().ok(),
            "accepted_events": ACCEPTED.load(Ordering::Relaxed),
            "duplicate_events": DUPLICATE.load(Ordering::Relaxed),
            "rejected_requests": REJECTED.load(Ordering::Relaxed),
            "malformed_requests": MALFORMED.load(Ordering::Relaxed),
            "max_batch_events": config.max_batch_events,
            "max_in_flight": config.max_in_flight,
            "in_flight": in_flight.load(Ordering::SeqCst)
        });
        return write_json_response(&mut stream, if store.is_ok() { 200 } else { 503 }, &body);
    }

    if !request_line.starts_with("POST /v1/ingest ") {
        let response = IngestResponse {
            accepted: false,
            accepted_events: 0,
            message: "not found".to_string(),
            retry_after_seconds: None,
            max_batch_events: None,
        };
        return write_json_response(&mut stream, 404, &response);
    }

    if config.endpoint_tokens.is_none()
        && !authorized_ingest_request(&request_text, config.bearer_token.as_deref())
    {
        REJECTED.fetch_add(1, Ordering::Relaxed);
        let response = IngestResponse {
            accepted: false,
            accepted_events: 0,
            message: "missing or invalid bearer token".to_string(),
            retry_after_seconds: None,
            max_batch_events: Some(config.max_batch_events),
        };
        return write_json_response(&mut stream, 401, &response);
    }

    let body = split_http_body(&request)?;
    let batch = match serde_json::from_slice::<IngestBatch>(body) {
        Ok(batch) => batch,
        Err(error) => {
            MALFORMED.fetch_add(1, Ordering::Relaxed);
            let response = IngestResponse {
                accepted: false,
                accepted_events: 0,
                message: format!("invalid ingest JSON: {error}"),
                retry_after_seconds: None,
                max_batch_events: Some(config.max_batch_events),
            };
            return write_json_response(&mut stream, 400, &response);
        }
    };

    if let Err(error) = validate_batch(&batch, config.max_batch_events) {
        REJECTED.fetch_add(1, Ordering::Relaxed);
        let response = IngestResponse {
            accepted: false,
            accepted_events: 0,
            message: error,
            retry_after_seconds: None,
            max_batch_events: Some(config.max_batch_events),
        };
        return write_json_response(&mut stream, 400, &response);
    }

    if let Some(tokens) = &config.endpoint_tokens {
        if !authorized_endpoint_request(&request_text, &batch.endpoint_id, tokens) {
            REJECTED.fetch_add(1, Ordering::Relaxed);
            let response = IngestResponse {
                accepted: false,
                accepted_events: 0,
                message: "endpoint authentication failed".into(),
                retry_after_seconds: None,
                max_batch_events: Some(config.max_batch_events),
            };
            return write_json_response(&mut stream, 401, &response);
        }
    }

    let newly_persisted = match write_accepted_events(&config.data_dir, &batch) {
        Ok(count) => count,
        Err(error) => {
            REJECTED.fetch_add(1, Ordering::Relaxed);
            let conflict = error.kind() == io::ErrorKind::InvalidData
                && error.to_string().contains("event ID reused");
            let response = IngestResponse {
                accepted: false,
                accepted_events: 0,
                message: if conflict {
                    "event ID conflict"
                } else {
                    "durable store unavailable"
                }
                .into(),
                retry_after_seconds: None,
                max_batch_events: Some(config.max_batch_events),
            };
            return write_json_response(&mut stream, if conflict { 409 } else { 503 }, &response);
        }
    };
    ACCEPTED.fetch_add(newly_persisted as u64, Ordering::Relaxed);
    DUPLICATE.fetch_add(
        (batch.events.len() - newly_persisted) as u64,
        Ordering::Relaxed,
    );
    let response = IngestResponse {
        accepted: true,
        accepted_events: batch.events.len(),
        message: format!("batch accepted; {newly_persisted} new events persisted"),
        retry_after_seconds: None,
        max_batch_events: Some(config.max_batch_events),
    };
    write_json_response(&mut stream, 202, &response)
}

fn authorized_endpoint_request(
    request: &str,
    endpoint_id: &str,
    tokens: &HashMap<String, String>,
) -> bool {
    tokens
        .get(endpoint_id)
        .is_some_and(|token| authorized_ingest_request(request, Some(token)))
}

fn non_empty_string(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn authorized_ingest_request(request_text: &str, expected_token: Option<&str>) -> bool {
    let Some(expected_token) = expected_token.filter(|token| !token.trim().is_empty()) else {
        return true;
    };

    bearer_token_from_request(request_text)
        .map(|actual_token| constant_time_eq(actual_token.as_bytes(), expected_token.as_bytes()))
        .unwrap_or(false)
}

fn bearer_token_from_request(request_text: &str) -> Option<&str> {
    let headers = request_text
        .split("\r\n\r\n")
        .next()
        .unwrap_or(request_text);
    headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if !name.eq_ignore_ascii_case("authorization") {
            return None;
        }

        let value = value.trim();
        let (scheme, token) = value.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
            Some(token.trim())
        } else {
            None
        }
    })
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let max_len = left.len().max(right.len());
    let mut diff = left.len() ^ right.len();
    for index in 0..max_len {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(left_byte ^ right_byte);
    }
    diff == 0
}

fn split_http_body(request: &[u8]) -> io::Result<&[u8]> {
    let separator = b"\r\n\r\n";
    let header_end = request
        .windows(separator.len())
        .position(|window| window == separator)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP body"))?;
    Ok(&request[header_end + separator.len()..])
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    read_http_request_with_budget(stream, REQUEST_TIMEOUT)
}

fn read_http_request_with_budget(stream: &mut TcpStream, budget: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + budget;
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let start = request.len().saturating_sub(3);
        let read = read_before_deadline(stream, &mut buffer, deadline)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete HTTP headers",
            ));
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(offset) = request[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = start + offset + 4;
            if end > MAX_REQUEST_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP headers exceed 64 KiB",
                ));
            }
            break end;
        }
        if request.len() >= MAX_REQUEST_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers exceed 64 KiB",
            ));
        }
    };
    let headers = std::str::from_utf8(&request[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP headers must be ASCII"))?;
    validate_http_headers(headers)?;
    let content_length = parse_content_length(headers)?;
    let expected = header_end + content_length;
    if request.len() > expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP body exceeds declared length",
        ));
    }
    while request.len() < expected {
        let remaining = (expected - request.len()).min(buffer.len());
        let read = read_before_deadline(stream, &mut buffer[..remaining], deadline)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete HTTP body",
            ));
        }
        request.extend_from_slice(&buffer[..read]);
    }
    Ok(request)
}

fn read_before_deadline(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "HTTP request deadline exceeded"))?;
    stream.set_read_timeout(Some(remaining))?;
    stream.read(buffer)
}

fn validate_http_headers(headers: &str) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP headers");
    if !headers.is_ascii() || !headers.ends_with("\r\n\r\n") {
        return Err(invalid());
    }
    let mut lines = headers[..headers.len() - 4].split("\r\n");
    let parts = lines
        .next()
        .ok_or_else(invalid)?
        .split(' ')
        .collect::<Vec<_>>();
    if parts.len() != 3
        || parts[0].is_empty()
        || parts[1].is_empty()
        || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1")
        || parts[..2]
            .iter()
            .any(|p| p.bytes().any(|b| b.is_ascii_control()))
    {
        return Err(invalid());
    }
    let mut authorization_seen = false;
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
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Transfer-Encoding is unsupported",
            ));
        }
        if name.eq_ignore_ascii_case("authorization") {
            if authorization_seen {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Authorization header",
                ));
            }
            authorization_seen = true;
        }
    }
    Ok(())
}

fn parse_content_length(headers: &str) -> io::Result<usize> {
    let mut length = None;
    for line in headers.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Content-Length header",
                ));
            }
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Content-Length header",
                ));
            }
            let parsed = value.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
            })?;
            if parsed > MAX_REQUEST_BODY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request body exceeds 8 MiB limit",
                ));
            }
            length = Some(parsed);
        }
    }
    Ok(length.unwrap_or(0))
}

fn write_json_response<T: serde::Serialize>(
    stream: &mut TcpStream,
    status_code: u16,
    body: &T,
) -> io::Result<()> {
    let reason = match status_code {
        200 => "OK",
        202 => "Accepted",
        401 => "Unauthorized",
        400 => "Bad Request",
        409 => "Conflict",
        503 => "Service Unavailable",
        404 => "Not Found",
        429 => "Too Many Requests",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let body = serde_json::to_vec(body)?;
    write!(
        stream,
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)
}

struct InFlightGuard {
    in_flight: Arc<AtomicUsize>,
}

impl InFlightGuard {
    fn try_acquire(in_flight: Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        // A compare/exchange loop works on both the supported older toolchains
        // and newer Rust releases that renamed AtomicUsize::fetch_update.
        let mut active = in_flight.load(Ordering::SeqCst);
        loop {
            if active >= limit {
                return None;
            }
            match in_flight.compare_exchange_weak(
                active,
                active + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(Self { in_flight }),
                Err(observed) => active = observed,
            }
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn admission_is_atomic_and_releases_slots_on_drop() {
        let active = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let workers = (0..16)
            .map(|_| {
                let active = Arc::clone(&active);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let guard = InFlightGuard::try_acquire(active, 4);
                    barrier.wait();
                    let admitted = guard.is_some();
                    drop(guard);
                    admitted
                })
            })
            .collect::<Vec<_>>();
        let admitted = workers
            .into_iter()
            .filter_map(|w| w.join().unwrap().then_some(()))
            .count();
        assert_eq!(admitted, 4);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert!(InFlightGuard::try_acquire(Arc::clone(&active), 0).is_none());
    }

    #[test]
    fn overloaded_connection_is_rejected_without_spawning_a_worker() {
        let (mut client, server) = socket_pair();
        let active = Arc::new(AtomicUsize::new(1));
        let config = ServerConfig {
            bind: "127.0.0.1:0".into(),
            data_dir: PathBuf::from("unused"),
            max_batch_events: 100,
            max_in_flight: 1,
            retry_after_seconds: 3,
            bearer_token: None,
            endpoint_tokens: None,
        };
        assert!(dispatch_connection(server, config, Arc::clone(&active))
            .unwrap()
            .is_none());
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 429"));
        assert_eq!(active.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn fragmented_http_request_preserves_exact_body() {
        let (mut client, mut server) = socket_pair();
        let writer = thread::spawn(move || {
            for chunk in [
                b"POST /v1/ingest HTTP/1.1\r\nContent-Length: 2\r".as_slice(),
                b"\n\r",
                b"\n{",
                b"}",
            ] {
                client.write_all(chunk).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
        });
        let request = read_http_request_with_budget(&mut server, Duration::from_secs(2)).unwrap();
        assert_eq!(split_http_body(&request).unwrap(), b"{}");
        writer.join().unwrap();
    }

    #[test]
    fn trickled_headers_and_body_share_one_request_deadline() {
        for prefix in [
            b"".as_slice(),
            b"POST /v1/ingest HTTP/1.1\r\nContent-Length: 1000\r\n\r\n",
        ] {
            let (mut client, mut server) = socket_pair();
            client.write_all(prefix).unwrap();
            let writer = thread::spawn(move || {
                for _ in 0..20 {
                    if client.write_all(b"x").is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            });
            let start = Instant::now();
            let error =
                read_http_request_with_budget(&mut server, Duration::from_millis(100)).unwrap_err();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ));
            assert!(start.elapsed() < Duration::from_secs(2));
            drop(server);
            writer.join().unwrap();
        }
    }

    #[test]
    fn incomplete_and_ambiguous_requests_are_rejected() {
        for request in [
            "POST /v1/ingest HTTP/1.1\r\n",
            "POST /v1/ingest HTTP/1.1\r\nContent-Length: 2\r\n\r\n{",
            "POST /v1/ingest HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST /v1/ingest HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            "POST /v1/ingest HTTP/1.1\r\nAuthorization: Bearer a\r\nauthorization: Bearer b\r\n\r\n",
            "POST /v1/ingest HTTP/1.1\r\n Content-Length: 0\r\n\r\n",
            "POST /v1/ingest HTTP/9.0\r\n\r\n",
            "POST /v1/ingest HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}",
        ] {
            let (mut client, mut server) = socket_pair();
            client.write_all(request.as_bytes()).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(read_http_request(&mut server).unwrap_err().kind(), io::ErrorKind::InvalidData, "{request}");
        }
    }

    const REQUEST_WITH_VALID_TOKEN: &str = concat!(
        "POST /v1/ingest HTTP/1.1\r\n",
        "Host: 127.0.0.1:8080\r\n",
        "Authorization: Bearer expected-token\r\n",
        "Content-Length: 2\r\n",
        "\r\n",
        "{}"
    );

    #[test]
    fn allows_ingest_when_no_token_is_configured() {
        assert!(authorized_ingest_request(
            "POST /v1/ingest HTTP/1.1\r\n\r\n{}",
            None
        ));
    }

    #[test]
    fn accepts_matching_bearer_token() {
        assert!(authorized_ingest_request(
            REQUEST_WITH_VALID_TOKEN,
            Some("expected-token")
        ));
    }

    #[test]
    fn rejects_missing_bearer_token_when_configured() {
        assert!(!authorized_ingest_request(
            "POST /v1/ingest HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n{}",
            Some("expected-token")
        ));
    }

    #[test]
    fn rejects_invalid_bearer_token() {
        let request = REQUEST_WITH_VALID_TOKEN.replace("expected-token", "wrong-token");

        assert!(!authorized_ingest_request(&request, Some("expected-token")));
    }

    #[test]
    fn parses_authorization_header_case_insensitively() {
        let request = concat!(
            "POST /v1/ingest HTTP/1.1\r\n",
            "authorization: bearer expected-token\r\n",
            "\r\n"
        );

        assert_eq!(bearer_token_from_request(request), Some("expected-token"));
    }

    #[test]
    fn ignores_authorization_text_in_body() {
        let request = concat!(
            "POST /v1/ingest HTTP/1.1\r\n",
            "Content-Length: 36\r\n",
            "\r\n",
            "Authorization: Bearer expected-token"
        );

        assert_eq!(bearer_token_from_request(request), None);
    }

    #[test]
    fn ignores_blank_configured_token() {
        assert!(authorized_ingest_request(
            "POST /v1/ingest HTTP/1.1\r\n\r\n{}",
            Some("  ")
        ));
    }

    #[test]
    fn endpoint_token_is_scoped_and_revocable() {
        let mut tokens = HashMap::from([
            ("endpoint-1".to_string(), "a".repeat(32)),
            ("endpoint-2".to_string(), "b".repeat(32)),
        ]);
        let request = format!(
            "POST /v1/ingest HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            "a".repeat(32)
        );
        assert!(authorized_endpoint_request(&request, "endpoint-1", &tokens));
        assert!(!authorized_endpoint_request(
            &request,
            "endpoint-2",
            &tokens
        ));
        tokens.remove("endpoint-1");
        assert!(!authorized_endpoint_request(
            &request,
            "endpoint-1",
            &tokens
        ));
    }

    #[test]
    fn request_body_limit_rejects_oversized_and_ambiguous_lengths() {
        assert_eq!(
            parse_content_length("Content-Length: 1024\r\n").unwrap(),
            1024
        );
        assert!(parse_content_length("Content-Length: 8388609\r\n").is_err());
        assert!(parse_content_length("Content-Length: 1\r\ncontent-length: 2\r\n").is_err());
        assert!(parse_content_length("Content-Length: not-a-number\r\n").is_err());
    }
}
