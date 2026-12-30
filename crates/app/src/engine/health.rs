//! A tunnel can stop passing traffic without the process exiting. Only check
//! the selected outbound after a burst of errors, never on a timer alone.
use super::{locked, Arc, Duration, Engine, Instant, LogLine, Session};

#[derive(Default)]
struct Failures {
    recent: std::collections::VecDeque<Instant>,
}

impl Failures {
    fn observe(&mut self, line: &LogLine, marker: &str, now: Instant) -> bool {
        if line.source != "core" || line.level != "ERROR" {
            return false;
        }
        let Some((_, outbound)) = line.text.split_once("using outbound/") else { return false };
        if !outbound.split_once('[').is_some_and(|(_, rest)| rest.starts_with(marker)) {
            return false;
        }
        self.recent.retain(|t| now.duration_since(*t) <= Duration::from_secs(15));
        self.recent.push_back(now);
        if self.recent.len() < 3 { return false; }
        self.recent.clear();
        true
    }
}

impl Engine {
    pub fn monitor_route(self: &Arc<Self>, url: String, notify: impl Fn(String) + Send + 'static) {
        let Some(session) = self.session() else { return };
        let Some(tag) = session.diagnostic_tag.get() else { return };
        if !Self::valid_check_url(&url) { return; }
        let marker = format!("{tag}]:");
        let engine = self.clone();
        let mut next = locked(&self.logs).1;
        tauri::async_runtime::spawn(async move {
            let mut failures = Failures::default();
            while engine.running_session(&session) {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if !engine.running_session(&session) { break; }
                let burst = {
                    let logs = locked(&engine.logs);
                    let now = Instant::now();
                    let first = logs.0.partition_point(|l| l.seq < next);
                    next = logs.1;
                    logs.0.range(first..).any(|l| failures.observe(l, &marker, now))
                };
                if !burst { continue; }
                if let Some(reason) = engine.verify_route(&session, &url).await {
                    engine.log_app("WARN", &format!("Сбой проверки через VPN: {reason}"));
                    notify(reason);
                }
                // Do not feed probes back into the detector or flood a failing route.
                tokio::time::sleep(Duration::from_secs(60)).await;
                next = locked(&engine.logs).1;
            }
        });
    }

    fn running_session(&self, session: &Session) -> bool {
        self.session().is_some_and(|s| s.id == session.id)
    }

    async fn verify_route(&self, session: &Session, url: &str) -> Option<String> {
        let tag = session.diagnostic_tag.get()?;
        if !self.running_session(session) { return None; }
        session.clash.delay(tag, url, 5000).await.err()?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !self.running_session(session) { return None; }
        let err = session.clash.delay(tag, url, 5000).await.err()?;
        if !self.running_session(session) { return None; }
        Some(super::network_reason(&err).unwrap_or(
            "Две проверки через выбранный сервер не прошли. Возможно, недоступен сам контрольный адрес."
        ).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_burst_on_the_selected_outbound_triggers_checks() {
        let mut failures = Failures::default();
        let now = Instant::now();
        let mut line = LogLine {
            seq: 1, source: "core", level: "ERROR".into(), time: String::new(),
            text: "open connection to site.example using outbound/vless[Main]: i/o timeout".into(),
        };
        for _ in 0..4 {
            assert!(!failures.observe(&line, "Other]:", now));
        }
        assert!(!failures.observe(&line, "Main]:", now));
        let later = now + Duration::from_secs(20);
        assert!(!failures.observe(&line, "Main]:", later));
        line.level = "INFO".into();
        assert!(!failures.observe(&line, "Main]:", later));
        line.level = "ERROR".into();
        assert!(!failures.observe(&line, "Main]:", later));
        assert!(failures.observe(&line, "Main]:", later));
        assert!(!failures.observe(&line, "Main]:", later));
    }
}
