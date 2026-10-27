//! Constrained loopback receiver using the real sender, validator and SQLite store.
//! No scanners, endpoint response actions, production services or external traffic.
use crustacian::edr_transport::{
    append_spool_event, send_spool_with_retry, spool_stats, validate_batch, IngestBatch,
    IngestResponse, RetryPolicy,
};
use crustacian::ingest_store::{event_count, write_accepted_events};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn replay() -> io::Result<Value> {
    let dir = tempfile::tempdir()?;
    let spool = dir.path().join("spool.ndjson");
    let store = dir.path().join("ingest");
    let event = json!({
        "schema_version":"crustacian.endpoint.telemetry.v0", "event_id":"synthetic-event-0001",
        "timestamp":"2026-01-01T00:00:00Z", "endpoint_id":"synthetic-endpoint",
        "asset_hostname":"synthetic-host", "platform":"fixture", "event_kind":"scan.result",
        "severity":"informational", "classifier":"synthetic.clean", "confidence":1.0,
        "actor":"portfolio-fixture", "auth_provider":"none", "lockout_recommended":false,
        "isolation_recommended":false, "forensic_snapshot_sha256":"",
        "evidence":"Synthetic clean scan result; no scanner executed"
    });
    append_spool_event(&spool, &event.to_string())?;
    assert_eq!(spool_stats(&spool)?.queued_events, 1);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/v1/ingest", listener.local_addr()?);
    let receiver_store = store.clone();
    let receiver = std::thread::spawn(move || -> io::Result<Vec<usize>> {
        let mut inserts = Vec::new();
        for step in 0..3 {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            let mut request = Vec::new();
            stream.read_to_end(&mut request)?;
            let offset = request
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .ok_or_else(|| io::Error::other("missing request body"))?
                + 4;
            let batch: IngestBatch = serde_json::from_slice(&request[offset..])?;
            validate_batch(&batch, 1).map_err(io::Error::other)?;
            let inserted = if step == 0 {
                0
            } else {
                write_accepted_events(&receiver_store, &batch)?
            };
            inserts.push(inserted);
            // Step 0 applies backpressure. Step 1 commits but deliberately sends an
            // incomplete acknowledgement, modeling the sender's uncertain outcome.
            let response = IngestResponse {
                accepted: step != 0,
                accepted_events: usize::from(step == 2),
                message: "synthetic constrained receiver".into(),
                retry_after_seconds: if step == 0 { Some(1) } else { None },
                max_batch_events: Some(1),
            };
            let body = serde_json::to_vec(&response)?;
            let status = if step == 0 { 503 } else { 202 };
            write!(stream, "HTTP/1.1 {status} Replay\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
            stream.write_all(&body)?;
        }
        Ok(inserts)
    });
    let policy = RetryPolicy {
        max_attempts: 1,
        initial_backoff: Duration::ZERO,
        max_backoff: Duration::ZERO,
        jitter: false,
    };
    let mut steps = vec![json!({"step":"durable-spool", "queued":1, "stored":0})];
    for (index, name) in [
        "backpressure-retains-event",
        "commit-with-incomplete-ack",
        "replay-acknowledged",
    ]
    .iter()
    .enumerate()
    {
        let report = send_spool_with_retry(&spool, "synthetic-endpoint", &url, None, 1, &policy)?;
        let queued = spool_stats(&spool)?.queued_events;
        let stored = if index == 0 { 0 } else { event_count(&store)? };
        assert_eq!(report.status_code, if index == 0 { 503 } else { 202 });
        assert_eq!(queued, usize::from(index != 2));
        assert_eq!(report.delivered_events, usize::from(index == 2));
        assert_eq!(stored, u64::from(index != 0));
        steps.push(json!({"step":name, "http_status":report.status_code,
            "acknowledged":report.delivered_events, "queued":queued, "stored":stored}));
    }
    let inserts = receiver
        .join()
        .map_err(|_| io::Error::other("receiver panicked"))??;
    assert_eq!(inserts, vec![0, 1, 0]);
    Ok(
        json!({"schema":"crustacian.telemetry.replay.v1", "synthetic":true,
        "mode":"actual-library-logic-with-constrained-loopback-receiver",
        "limits":["No scanner executed", "No authentication or TLS exercised", "No investigation UI or Athernex adapter exercised", "Backpressure and incomplete acknowledgement are injected"],
        "event":event, "steps":steps, "new_rows_per_request":inserts}),
    )
}

fn main() -> io::Result<()> {
    println!("{}", serde_json::to_string_pretty(&replay()?)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn replay_is_deterministic_and_preserves_exactly_one_event() {
        assert_eq!(super::replay().unwrap(), super::replay().unwrap());
    }
}
