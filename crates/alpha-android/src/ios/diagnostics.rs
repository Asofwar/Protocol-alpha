//! Address-free events for the iPhone extension. No profile, endpoint,
//! server-provided string or arbitrary system error crosses this boundary.

use std::io;
use std::os::unix::net::UnixStream;

use alpha_cli::journal::{Entry, Event, Journal};
use serde_json::{json, Value};

/// One cursor per control socket. A repeated event arrives with the same
/// sequence number and an updated count. Health events have their own queue.
pub(super) fn send(stream: &UnixStream, journal: &Journal, after: &mut u64) -> io::Result<()> {
    let page = journal.read(*after);
    let rows: Vec<_> = page.entries.iter().map(record).collect();
    super::reply(stream, &serde_json::to_vec(&rows)?)?;
    *after = page.next;
    Ok(())
}

fn record(entry: &Entry) -> Value {
    let mut row = json!({
        "seq": entry.seq, "time_ms": entry.time_ms, "last_ms": entry.last_ms,
        "count": entry.count, "level": entry.level,
    });
    let code = match &entry.event {
        Event::ServiceStarted { .. } => "service_started",
        Event::ServiceStopped => "service_stopped",
        Event::Start { .. } => "start",
        Event::Connecting { .. } => "connecting",
        Event::NoAnswer { transport, .. } => {
            row["transport"] = json!(transport);
            "no_answer"
        }
        Event::Connected { transport, .. } => {
            row["transport"] = json!(transport);
            "connected"
        }
        Event::Moved { to, .. } => {
            row["transport"] = json!(to);
            "moved"
        }
        Event::Lost { transport } => {
            row["transport"] = json!(transport);
            "lost"
        }
        Event::Offline => "offline",
        Event::NetworkChanged => "network_changed",
        Event::HttpsOn => "https_on",
        Event::HttpsConnected { framing, .. } => {
            set_framing(&mut row, framing);
            "https_connected"
        }
        Event::HttpsFailed {
            reason,
            status,
            certificate_issue,
            ..
        } => {
            row["reason"] = json!(reason);
            if let Some(issue) = certificate_issue {
                row["certificate_issue"] = json!(issue);
            }
            if let Some(status) = status {
                row["status"] = json!(status);
            }
            "https_failed"
        }
        Event::HttpsLost {
            reason,
            framing,
            retry_ms,
            ..
        } => {
            if let Some(reason) = reason {
                row["reason"] = json!(reason);
            }
            if let Some(framing) = framing {
                set_framing(&mut row, framing);
            }
            if let Some(delay) = retry_ms {
                row["retry_ms"] = json!(delay);
            }
            "https_lost"
        }
        Event::HttpsNoAddress { .. } => "https_no_address",
        Event::DnsNotApplied => "dns_not_applied",
        Event::SendFailed { .. } => "send_failed",
        Event::Failed { .. } => "failed",
        Event::Retry { delay_secs } => {
            row["retry_ms"] = json!(delay_secs.saturating_mul(1000));
            "retry"
        }
        Event::Stopped { .. } => "stopped",
    };
    row["code"] = json!(code);
    row
}

fn set_framing(row: &mut Value, framing: &str) {
    if matches!(framing, "h2" | "websocket") {
        row["framing"] = json!(framing);
    }
}

#[cfg(test)]
mod tests {
    use alpha_cli::journal::{CertificateIssue, HttpsFailure, HttpsLoss};

    use super::*;

    #[test]
    fn more_than_one_frame_and_a_repeat_keep_the_cursor() {
        let journal = Journal::new();
        for index in 0..alpha_cli::journal::MAX_ENTRIES {
            journal.note(
                Some("ios"),
                Event::Connecting {
                    udp: Some(format!("{index}:{}", "u".repeat(250))),
                    https: Some("h".repeat(250)),
                },
            );
        }
        let (writer, mut reader) = UnixStream::pair().unwrap();
        let mut after = 0;
        let mut read = || {
            send(&writer, &journal, &mut after).unwrap();
            let bytes = super::super::read_data(&mut reader).unwrap();
            serde_json::from_slice::<Vec<Value>>(&bytes).unwrap()
        };
        let mut pages = 0;
        let mut rows = Vec::new();
        loop {
            let page = read();
            if page.is_empty() {
                break;
            }
            pages += 1;
            rows.extend(page);
            assert!(rows.len() <= alpha_cli::journal::MAX_ENTRIES);
        }
        assert!(pages > 1);
        assert_eq!(rows.len(), alpha_cli::journal::MAX_ENTRIES);
        assert!(rows.windows(2).all(|w| w[0]["seq"] != w[1]["seq"]));
        journal.note(Some("ios"), Event::Retry { delay_secs: 1 });
        let first = read();
        journal.note(Some("ios"), Event::Retry { delay_secs: 1 });
        let again = read();
        assert_eq!(first[0]["seq"], again[0]["seq"]);
        assert_eq!(again[0]["count"], 2);
        assert!(read().is_empty());
    }

    #[test]
    fn no_names_paths_or_system_messages_in_a_diagnostic_record() {
        let journal = Journal::new();
        let secret = || "private.test/secret".to_owned();
        for event in [
            Event::HttpsLost {
                server: secret(),
                reason: Some(HttpsLoss::WriteTimeout),
                framing: Some("websocket".into()),
                retry_ms: Some(750),
            },
            Event::HttpsConnected {
                server: secret(),
                framing: secret(),
            },
            Event::HttpsFailed {
                reason: HttpsFailure::Status,
                certificate_issue: None,
                status: Some(403),
                detail: Some(secret()),
            },
            Event::Failed { error: secret() },
            Event::HttpsFailed {
                reason: HttpsFailure::Certificate,
                status: None,
                certificate_issue: Some(CertificateIssue::UnknownIssuer),
                detail: Some(secret()),
            },
        ] {
            journal.note(Some(&secret()), event);
        }
        let page = journal.read(0);
        let rows: Vec<_> = page.entries.iter().map(record).collect();
        assert!(!serde_json::to_string(&rows).unwrap().contains("private"));
        assert_eq!(rows[0]["code"], "https_lost");
        assert_eq!(rows[0]["reason"], "write_timeout");
        assert_eq!(rows[0]["retry_ms"], 750);
        assert_eq!(rows[0]["framing"], "websocket");
        assert!(rows[1].get("framing").is_none());
        assert_eq!(rows[2]["status"], 403);
        assert_eq!(rows[4]["certificate_issue"], "unknown_issuer");
        assert_eq!(rows[3]["level"], "error");
    }
}
