use std::path::PathBuf;

use retunl_core::{AppData, InboundMode, Route};

use super::*;

fn test_core() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("SING_BOX") {
        return Some(PathBuf::from(p)).filter(|p| p.exists());
    }
    let rel = if cfg!(windows) {
        "../../.tools/sing-box/sing-box-1.14.4-windows-amd64/sing-box.exe"
    } else {
        "../../.tools/sing-box/sing-box-1.14.4-darwin-arm64/sing-box"
    };
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    p.exists().then_some(p)
}

#[test]
fn interruption_reasons_are_scoped_and_safe_for_notifications() {
    let engine = Engine::new(None);
    engine.push_core_line("FATAL[0000] previous session failed");
    engine.begin_core_log();
    engine.push_core_line("+0300 2026-11-06 12:01:35 ERROR request to one site failed");
    assert_eq!(engine.core_error(true), None);
    assert_eq!(engine.core_error(false).as_deref(), Some("request to one site failed"));
    engine.push_core_line("FATAL[0001] server.example:443: connection reset by peer");
    assert_eq!(engine.core_error(true).as_deref(), Some("Удалённая сторона разорвала соединение."));
    assert!(interruption_reason("no such host").contains("DNS"));
    assert!(interruption_reason("i/o timeout").contains("ожидания"));
    assert!(!interruption_reason("https://example.org/private").contains("private"));
    assert!(!Status::failed("Ошибка запуска".into()).interrupted);
    let status = Status::interrupted(Some("Test".into()), "Сбой".into());
    assert_eq!(status.profile.as_deref(), Some("Test"));
    assert_eq!(status.phase, Phase::Failed);
    assert!(status.interrupted);
}

/// A real connection in proxy mode, without touching the system proxy.
#[tokio::test(flavor = "multi_thread")]
async fn connect_and_disconnect() {
    let Some(core) = test_core() else {
        eprintln!("sing-box not found, skipping");
        return;
    };
    std::env::set_var("RETUNL_NO_SYSTEM_PROXY", "1");
    let dir = std::env::temp_dir().join(format!("retunl-engine-{}", uuid::Uuid::new_v4().simple()));
    let paths = Paths { exe_dir: dir.clone(), data_dir: dir.join("data"), local_dir: dir.join("local"), portable: false };
    for d in [paths.data_dir.clone(), paths.core_dir(), paths.ruleset_dir(), paths.run_dir()] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(&core, paths.core_dir().join(crate::paths::CORE_EXE)).unwrap();

    let mut data = AppData::default();
    data.settings.mode = InboundMode::SystemProxy;
    data.settings.final_route = Route::Direct;
    data.settings.mixed_port = pick_port(0);
    let port = data.settings.mixed_port;

    let engine = Arc::new(Engine::new(None));
    let request = || StartRequest { data: data.clone(), paths: paths.clone(), http: crate::fetch::http_client(), elevated: false };
    let req = request();
    engine.start(req).await.expect("connect");
    assert_eq!(engine.status().phase, Phase::Running);
    assert!(!port_free(port), "proxy port is not listening");
    assert!(engine.poll(true, false).await.traffic.is_some());

    engine.stop().await;
    let until = Instant::now() + Duration::from_secs(10);
    while engine.status().phase != Phase::Stopped && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(engine.status().phase, Phase::Stopped);
    assert!(port_free(port), "sing-box still holds the port");
    let (lines, _) = engine.logs_after(0);
    assert!(lines.iter().any(|l| l.source == "core"), "no sing-box output in the log");
    assert!(!engine.status().interrupted);

    // Terminate only our isolated child without going through the stop command.
    engine.start(request()).await.expect("reconnect");
    engine.push_core_line("+0300 2026-11-06 12:01:35 ERROR unrelated request timeout");
    // On macOS the child is a supervisor. Let it terminate and reap the
    // real core, still without marking this as an Engine::stop request.
    #[cfg(target_os = "macos")]
    {
        let g = engine.lock();
        assert!(sys::request_stop(g.stop.as_ref().unwrap(), g.child.as_ref().unwrap().id()));
    }
    #[cfg(not(target_os = "macos"))]
    engine.lock().child.as_mut().unwrap().kill().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while engine.status().phase == Phase::Running && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let status = engine.status();
    assert_eq!(status.phase, Phase::Failed);
    assert!(status.interrupted);
    assert!(status.error.unwrap().contains("sing-box"));
    assert!(port_free(port), "core still owns the port after interruption");
    engine.start(request()).await.expect("recover");
    assert!(!engine.status().interrupted);
    engine.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Test the actual Clash delay endpoint against loopback only. No public DNS,
/// external test site, TUN interface or operating system proxy is required.
#[tokio::test(flavor = "multi_thread")]
async fn diagnostics_use_running_outbound() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(core) = test_core() else { return };
    std::env::set_var("RETUNL_NO_SYSTEM_PROXY", "1");
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths {
        exe_dir: dir.path().into(), data_dir: dir.path().join("data"),
        local_dir: dir.path().join("local"), portable: false,
    };
    for d in [paths.data_dir.clone(), paths.core_dir(), paths.ruleset_dir(), paths.run_dir()] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(core, paths.core_dir().join(crate::paths::CORE_EXE)).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = "https://example.org/check";
    let server = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        // Stand in for a proxy and its origin, without forwarding any bytes.
        async fn headers(client: &mut tokio::net::TcpStream) -> String {
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 4096 {
                bytes.push(client.read_u8().await.unwrap());
            }
            String::from_utf8(bytes).unwrap()
        }
        let connect = headers(&mut client).await;
        assert!(connect.starts_with("CONNECT example.org:443 "), "{connect}");
        // A controlled failure must not stop or replace the active session.
        client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await.unwrap();
    });
    let mut data = AppData::default();
    data.settings.mode = InboundMode::SystemProxy;
    data.settings.final_route = Route::Proxy;
    data.settings.mixed_port = pick_port(0);
    data.settings.controller_port = pick_port(0);
    data.settings.active_profile = Some("local".into());
    let outbound = serde_json::json!({"type": "http", "server": "127.0.0.1", "server_port": port});
    data.profiles.push(retunl_core::Profile::new("local", "Тест #1", outbound));
    let engine = Arc::new(Engine::new(None));
    let req = StartRequest { data, paths, http: crate::fetch::http_client(), elevated: false };
    engine.start(req).await.expect("connect");
    let first = engine.status().since;
    assert_eq!(engine.check_route("http://example.org/check").await, (None, None));
    let (delay, addresses) = engine.check_route(url).await;
    tokio::time::timeout(Duration::from_secs(2), server).await.unwrap().unwrap();

    // The local upstream is gone but the proxy itself stays alive. Send three
    // real requests through it, verifying the core's log format and tag.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    engine.monitor_route(url.to_string(), move |reason| { let _ = tx.send(reason); });
    let local = engine.session().unwrap().mixed_port;
    for _ in 0..3 {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", local)).await.unwrap();
        client.write_all(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n").await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.read_u8()).await;
    }
    let warning = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await;
    let poll = engine.poll(true, true).await;
    engine.stop().await;
    assert_eq!(delay, Some(Err(())));
    assert!(addresses.is_none());
    assert_eq!(poll.status.since, first);
    assert!(poll.connections.is_some());
    assert!(poll.traffic.unwrap().outbounds.is_some());
    assert_eq!(poll.status.phase, Phase::Running);
    assert!(!warning.expect("missing route warning").unwrap().is_empty());
}

#[cfg(windows)]
mod vless_compare;

/// A block rule: the request is counted, and the debug lines sing-box
/// prints for it stay out of a log set to the normal level.
#[tokio::test(flavor = "multi_thread")]
async fn counts_blocked_requests() {
    let Some(core) = test_core() else {
        eprintln!("sing-box not found, skipping");
        return;
    };
    std::env::set_var("RETUNL_NO_SYSTEM_PROXY", "1");
    let dir = std::env::temp_dir().join(format!("retunl-blocks-{}", uuid::Uuid::new_v4().simple()));
    let paths = Paths { exe_dir: dir.clone(), data_dir: dir.join("data"), local_dir: dir.join("local"), portable: false };
    for d in [paths.data_dir.clone(), paths.core_dir(), paths.ruleset_dir(), paths.run_dir()] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(&core, paths.core_dir().join(crate::paths::CORE_EXE)).unwrap();

    let mut data = AppData::default();
    data.settings.mode = InboundMode::SystemProxy;
    data.settings.final_route = Route::Direct;
    data.settings.mixed_port = pick_port(0);
    data.settings.log_level = "info".into();
    // the other test runs at the same time: its own control port
    data.settings.controller_port = pick_port(0);
    data.rules.push(retunl_core::Rule {
        id: "ads".into(),
        name: "Реклама".into(),
        enabled: true,
        domains: vec!["blocked.example".into()],
        route: Route::Block,
        ..Default::default()
    });
    let port = data.settings.mixed_port;

    let stats = paths.data_dir.join("stats.json");
    let engine = Arc::new(Engine::new(Some(stats.clone())));
    let req = StartRequest { data, paths: paths.clone(), http: crate::fetch::http_client(), elevated: false };
    engine.start(req).await.expect("connect");
    let http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let r = http.get("http://ads.blocked.example/pixel").send().await;
    assert!(r.as_ref().map_or(true, |r| !r.status().is_success()), "the blocked request went through: {r:?}");
    let until = Instant::now() + Duration::from_secs(5);
    while engine.blocks.stats().session == 0 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let s = engine.poll(false, false).await.blocks;
    assert_eq!(s.session, 1);
    assert!(s.counting);
    assert_eq!(s.top, vec![("ads.blocked.example".to_string(), 1)]);

    engine.stop().await;
    let until = Instant::now() + Duration::from_secs(10);
    while engine.status().phase != Phase::Stopped && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (lines, _) = engine.logs_after(0);
    assert!(lines.iter().any(|l| l.source == "core"), "no sing-box output in the log");
    assert!(!lines.iter().any(|l| l.level == "DEBUG"), "debug lines leaked into the log");
    // the total is saved when the connection ends
    assert_eq!(Engine::new(Some(stats)).blocks.stats().total, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
/// WireSock for real, in proxy mode. `RETUNL_WS_CONF`: a WireGuard `.conf`
/// (masking in `#@ws:` lines), `RETUNL_WS_IP`: the address its server goes
/// out from, `RETUNL_WS_LOG`: where the report goes (the Ctrl+Break sent
/// to WireSock takes this process's console, and its output with it).
/// Needs WireSock VPN Client and a prompt run as administrator:
///
/// ```text
/// cargo test -p retunl wiresock_live -- --ignored --nocapture
/// ```
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn wiresock_live() {
    wiresock_live_in(false).await;
}

/// The same with the virtual adapter: curl.exe goes to the server by a
/// rule, the rest of the computer straight out.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn wiresock_live_tun() {
    wiresock_live_in(true).await;
}

#[cfg(windows)]
async fn wiresock_live_in(tun: bool) {
    let report = std::env::var("RETUNL_WS_LOG").expect("RETUNL_WS_LOG");
    let say = {
        let report = report.clone();
        move |text: &str| {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&report) {
                let _ = writeln!(f, "{text}");
            }
        }
    };
    let said = say.clone();
    std::panic::set_hook(Box::new(move |info| said(&format!("FAILED: {info}"))));
    let conf = std::fs::read_to_string(std::env::var("RETUNL_WS_CONF").expect("RETUNL_WS_CONF")).unwrap();
    let want_ip = std::env::var("RETUNL_WS_IP").expect("RETUNL_WS_IP");
    let core = test_core().expect("sing-box");
    assert!(sys::is_elevated(), "run it as administrator");
    std::env::set_var("RETUNL_NO_SYSTEM_PROXY", "1");
    let dir = std::env::temp_dir().join(format!("retunl-wiresock-{}", uuid::Uuid::new_v4().simple()));
    let paths = Paths { exe_dir: dir.clone(), data_dir: dir.join("data"), local_dir: dir.join("local"), portable: false };
    for d in [paths.data_dir.clone(), paths.core_dir(), paths.ruleset_dir(), paths.run_dir()] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(&core, paths.core_dir().join(crate::paths::CORE_EXE)).unwrap();

    let wg = retunl_core::wgconf::parse(&conf, "WireSock").unwrap();
    let ws = retunl_core::WireSock { enabled: true, ..wg.wiresock.unwrap_or_default() };
    say(&format!("masking: {ws:?}"));
    let mut data = AppData::default();
    data.profiles.push(retunl_core::Profile { wiresock: Some(ws), ..retunl_core::Profile::new("ws", wg.profile.name, wg.profile.outbound) });
    data.settings.active_profile = Some("ws".into());
    if tun {
        data.settings.mode = InboundMode::Tun;
        data.settings.final_route = Route::Direct;
        data.rules.push(retunl_core::Rule {
            id: "curl".into(),
            name: "curl".into(),
            enabled: true,
            apps: vec!["curl.exe".into()],
            route: Route::Profile { id: "ws".into() },
            ..Default::default()
        });
    } else {
        data.settings.mode = InboundMode::SystemProxy;
        data.settings.final_route = Route::Proxy;
    }
    data.settings.mixed_port = pick_port(0);
    data.settings.controller_port = pick_port(0);
    let port = data.settings.mixed_port;

    let engine = Arc::new(Engine::new(None));
    let req = StartRequest { data: data.clone(), paths: paths.clone(), http: crate::fetch::http_client(), elevated: true };
    let started = engine.start(req).await;
    let print_log = |from: u64| {
        let (lines, _) = engine.logs_after(from);
        for l in &lines {
            say(&format!("  [{} {}] {}", l.source, l.level, l.text));
        }
        lines.last().map_or(from, |l| l.seq)
    };
    let seen = print_log(0);
    started.expect("connect");
    let warnings = engine.status().warnings;
    say(&format!("warnings: {warnings:?}"));
    assert!(warnings.is_empty());
    let link = engine.wiresock_link().expect("WireSock is up");
    let running = |name: &str| sys::processes().iter().any(|p| p.name.eq_ignore_ascii_case(name));
    assert!(running("wiresock-client.exe") && running("retunl-wiresock-out.exe"));

    if tun {
        // curl.exe goes to the server by its rule, this test straight out
        let out = std::process::Command::new("curl.exe").args(["-s", "--max-time", "15", "https://api.ipify.org"]).output().unwrap();
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        say(&format!("curl.exe goes out from {ip}"));
        assert_eq!(ip, want_ip);
        let direct = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(15)).build().unwrap();
        let ip = direct.get("https://api.ipify.org").send().await.unwrap().text().await.unwrap();
        say(&format!("the rest goes out from {ip}"));
        assert_ne!(ip.trim(), want_ip);
    } else {
        // the proxy goes out from the server
        let http = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        let ip = http.get("https://api.ipify.org").send().await.unwrap().text().await.unwrap();
        say(&format!("goes out from {ip}"));
        assert_eq!(ip.trim(), want_ip);
    }

    // latency and speed of the server go through WireSock too
    let through = crate::wiresock::through_tunnel(data.profiles[0].clone(), Some(&link));
    let lat = crate::probe::measure(&paths, &data.settings, vec![through.clone()], engine.job()).await.unwrap();
    say(&format!("latency: {:?}", lat["ws"]));
    assert!(lat["ws"].ms.is_some(), "{:?}", lat["ws"]);
    let speed = crate::speed::run(&paths, &data.settings, Some(through), engine.job(), |_| {}).await.unwrap();
    say(&format!("speed: direct {:?}; vpn {:?}", speed.direct, speed.vpn));
    assert!(speed.vpn.as_ref().is_some_and(|v| v.mbps.is_some()), "{:?}", speed.vpn);

    engine.stop().await;
    let until = Instant::now() + Duration::from_secs(10);
    while engine.status().phase != Phase::Stopped && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    print_log(seen);
    assert_eq!(engine.status().phase, Phase::Stopped);
    // WireSock and the helper end with the connection
    let until = Instant::now() + Duration::from_secs(5);
    while (running("wiresock-client.exe") || running("retunl-wiresock-out.exe")) && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!running("wiresock-client.exe"), "WireSock is still running");
    assert!(!running("retunl-wiresock-out.exe"), "the helper is still running");
    say("PASSED");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn public_ip_probe_is_opt_in_and_limited_to_the_trace_endpoint() {
    use crate::public_ip::Probe;
    use retunl_core::Profile;
    let dir = tempfile::tempdir().unwrap();
    let mut data = AppData::default();
    let parsed = retunl_core::links::parse_link("socks5://127.0.0.1:19080#Test").unwrap();
    data.profiles.push(Profile::new("x", "Test", parsed.outbound));
    data.settings.active_profile = Some("x".into());
    let opts = BuildOptions {
        ruleset_dir: dir.path().into(),
        controller_secret: "test".into(),
        cache_file: None,
        extended_available: false,
        direct_dns_tls: false,
        wiresock: None,
    };
    let mut built = singbox::build(&data, &opts).unwrap();
    let original = built.config.clone();
    assert!(Probe::configure(&mut built, &data).is_none());
    assert_eq!(built.config, original);
    data.settings.tray_ips = true;
    Probe::configure(&mut built, &data).unwrap();
    let inbound = built.config["inbounds"].as_array().unwrap().last().unwrap();
    assert_eq!(inbound["listen"], "127.0.0.1");
    assert_eq!(inbound["users"].as_array().unwrap().len(), 2);
    let rules = built.config["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["outbound"], "direct");
    assert_eq!(rules[1]["outbound"], "Test");
    assert_eq!(rules[2]["action"], "reject");
    for rule in &rules[0..2] {
        assert_eq!(rule["inbound"], inbound["tag"]);
        assert_eq!(rule["ip_cidr"], "1.1.1.1/32");
        assert_eq!(rule["port"], 443);
    }
    let file = dir.path().join("ip.json");
    std::fs::write(&file, serde_json::to_vec(&built.config).unwrap()).unwrap();
    for bin in [test_core(), std::env::var_os("SING_BOX_LX").map(PathBuf::from)].into_iter().flatten() {
        check_config(&bin, &file, dir.path()).unwrap();
    }
}
