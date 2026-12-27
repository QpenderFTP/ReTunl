//! Connecting, live statistics and the log.

use serde::Serialize;

use super::{St, R};
use crate::engine::{LogLine, Poll};

#[tauri::command]
pub async fn connect(st: St<'_>) -> R<()> {
    st.connect().await
}

#[tauri::command]
pub async fn disconnect(st: St<'_>) -> R<()> {
    st.engine.stop().await;
    Ok(())
}

#[tauri::command]
pub async fn poll(st: St<'_>, connections: bool, summary: Option<bool>) -> R<Poll> {
    Ok(st.engine.poll(connections, summary.unwrap_or(false)).await)
}

#[derive(Serialize)]
pub struct Diagnostics {
    // None means no endpoint or a literal IP (no DNS query required).
    dns: Option<bool>,
    samples: Vec<Option<u32>>,
    http_tested: bool,
    valid_url: bool,
    http_ms: Option<u32>,
    addresses: Option<String>,
}

/// Run only on user request. The webview cannot supply a host, port or tag.
#[tauri::command]
pub async fn diagnose(st: St<'_>) -> R<Diagnostics> {
    let data = st.snapshot();
    let host = data.active_profile().and_then(|p| p.address()).map(|(h, _)| h);
    let endpoint = async {
        let Some(host) = host else { return (None, vec![]) };
        let literal = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok();
        let Ok(ip) = crate::icmp::resolve(Some(host)).await else {
            return (Some(false), vec![]);
        };
        let mut samples = Vec::new();
        for _ in 0..3 {
            let result = crate::util::blocking(move || crate::icmp::echo(ip)).await;
            samples.push(result.ok().and_then(Result::ok));
        }
        ((!literal).then_some(true), samples)
    };
    let ((dns, samples), (delay, addresses)) =
        tokio::join!(endpoint, st.engine.check_route(&data.settings.test_url));
    Ok(Diagnostics {
        dns, samples, http_tested: delay.is_some(),
        valid_url: crate::engine::Engine::valid_check_url(&data.settings.test_url),
        http_ms: delay.and_then(Result::ok), addresses,
    })
}

#[tauri::command]
pub async fn close_connection(st: St<'_>, id: String) -> R<()> {
    st.engine.close_connection(&id).await
}

#[tauri::command]
pub async fn close_all_connections(st: St<'_>) -> R<()> {
    st.engine.close_all().await
}

#[derive(Serialize)]
pub struct Logs {
    lines: Vec<LogLine>,
    last: u64,
}

#[tauri::command]
pub fn get_logs(st: St<'_>, after: u64) -> Logs {
    let (lines, last) = st.engine.logs_after(after);
    Logs { lines, last }
}

#[tauri::command]
pub fn clear_logs(st: St<'_>) {
    st.engine.clear_logs();
}
