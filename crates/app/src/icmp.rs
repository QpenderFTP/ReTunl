//! Endpoint echo time, independent of the selected VPN protocol and core.
use crate::probe::Latency;
use std::{collections::HashMap, net::IpAddr, time::Duration};

pub async fn measure(profiles: Vec<(String, Option<String>)>) -> HashMap<String, Latency> {
    let mut results = HashMap::new();
    for batch in profiles.chunks(8) {
        let mut tasks = Vec::new();
        for (id, host) in batch {
            tasks.push((id.clone(), tokio::spawn(ping(host.clone()))));
        }
        for (id, task) in tasks {
            let result = task.await.map_err(|e| e.to_string()).and_then(|r| r);
            let (ms, error) = match result {
                Ok(ms) => (Some(ms), None),
                Err(message) => (None, Some(message)),
            };
            results.insert(
                id,
                Latency {
                    ms,
                    error,
                    at: retunl_core::util::now_unix(),
                },
            );
        }
    }
    results
}

async fn ping(host: Option<String>) -> Result<u32, String> {
    let ip = resolve(host).await?;
    crate::util::blocking(move || echo(ip)).await?
}

pub(crate) async fn resolve(host: Option<String>) -> Result<IpAddr, String> {
    let host = host.ok_or("У профиля нет адреса для ICMP")?;
    let addresses = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host.trim_matches(['[', ']']), 0)),
    )
    .await
    .map_err(|_| "Тайм-аут DNS")?
    .map_err(|e| format!("DNS: {e}"))?;
    let mut ips: Vec<_> = addresses.map(|a| a.ip()).collect();
    ips.sort_by_key(|a| !a.is_ipv4());
    ips.into_iter().next().ok_or_else(|| "DNS не вернул адрес сервера".into())
}

pub(crate) fn echo(ip: IpAddr) -> Result<u32, String> {
    use std::{
        process::{Command, Stdio},
        time::Instant,
    };
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        let root = std::env::var_os("SystemRoot").ok_or("Не найдена папка Windows")?;
        let mut cmd = Command::new(std::path::PathBuf::from(root).join("System32/ping.exe"));
        cmd.creation_flags(0x08000000)
            .args(["-n", "1", "-w", "2000"]);
        cmd
    };
    #[cfg(not(windows))]
    let mut cmd = {
        #[cfg(target_os = "android")]
        let path = if ip.is_ipv4() {
            "/system/bin/ping"
        } else {
            "/system/bin/ping6"
        };
        #[cfg(not(target_os = "android"))]
        let path = if ip.is_ipv4() {
            "/sbin/ping"
        } else {
            "/sbin/ping6"
        };
        let mut cmd = Command::new(path);
        cmd.env("LC_ALL", "C").args(["-n", "-c", "1"]);
        cmd
    };
    let mut child = cmd
        .arg(ip.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("ICMP недоступен: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().map_err(|e| e.to_string())?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Нет ответа ICMP".into());
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        if let Some(ms) = reply_ms(&out.stdout) {
            return Ok(ms);
        }
    }
    Err("Нет ответа ICMP (сервер может блокировать ping)".into())
}

fn reply_ms(output: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(output);
    for line in text.lines() {
        #[cfg(windows)]
        {
            // Localized ping.exe uses attached units for RTT, but none for bytes or TTL.
            if !line.contains(':') || line.contains(',') {
                continue;
            }
            for field in line.split_whitespace() {
                if let Some((_, value)) = field.split_once(['=', '<']) {
                    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
                    if digits > 0
                        && digits < value.len()
                        && !value[digits..].bytes().all(|b| b.is_ascii_punctuation())
                    {
                        return value[..digits].parse().ok();
                    }
                }
            }
        }
        #[cfg(not(windows))]
        if let Some(value) = line
            .split_once("time=")
            .or_else(|| line.split_once("time<"))
            .and_then(|(_, s)| s.split_whitespace().next())
        {
            return value.parse::<f64>().ok().map(|n| n.round() as u32);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn loopback_returns_echo() {
        assert!(super::echo(std::net::Ipv4Addr::LOCALHOST.into()).is_ok());
    }
}
