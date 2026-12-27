//! Quick Settings enters here from the VPN process, which has no Activity,
//! webview or Tauri plugin registry. Use the same config builder as the UI.
use super::*;
use jni::objects::{JObject, JString};
use jni::sys::jstring;
use jni::JNIEnv;

static PROBE: Mutex<Option<crate::public_ip::Probe>> = Mutex::new(None);

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

async fn prepare(dir: PathBuf) -> Result<String, String> {
    // Both Tauri Android data paths resolve to Context.getDataDir().
    let paths = Paths {
        data_dir: dir.clone(),
        local_dir: dir.clone(),
        exe_dir: dir,
        portable: false,
    };
    let bytes = std::fs::read(paths.data_file()).map_err(|_| "Сначала добавьте сервер в ReTunl")?;
    let mut data: AppData = serde_json::from_slice(&bytes).map_err(|_| "Не удалось прочитать настройки ReTunl")?;
    let profile = describe_route(&data).ok_or("Сначала выберите сервер в ReTunl")?;
    data.settings.mode = InboundMode::Tun;
    let port = pick_port(data.settings.controller_port);
    data.settings.controller_port = port;
    let engine = Engine::new(None);
    engine.check_cisco(&mut data).await?;
    std::fs::create_dir_all(paths.run_dir()).map_err(|e| e.to_string())?;
    let opts = BuildOptions {
        ruleset_dir: paths.ruleset_dir(),
        controller_secret: uuid::Uuid::new_v4().simple().to_string(),
        cache_file: Some(paths.run_dir().join("cache.db")),
        extended_available: true,
        direct_dns_tls: false,
        wiresock: None,
    };
    let prepared = engine.prepare_config(&data, &paths, &fetch::http_client(), &opts).await?;
    let log = paths.run_dir().join("core.log");
    std::fs::write(&log, b"").map_err(|e| e.to_string())?;
    let config = sys::with_log_file(&prepared.config, &log)?;
    let mut status = Status::new(Phase::Running);
    status.since = Some(now_unix());
    status.mode = Some(InboundMode::Tun);
    status.core = Some(prepared.kind);
    status.profile = Some(profile.clone());
    status.warnings = prepared.warnings;
    save_session(&paths, Saved {
        port,
        diagnostic_tag: prepared.diagnostic_tag,
        secret: opts.controller_secret,
        signatures: rule_signatures(&data),
        status,
    })?;
    let probe = prepared.ip_probe.is_some();
    *locked(&PROBE) = prepared.ip_probe;
    Ok(serde_json::json!({ "config": config, "profile": profile, "probe": probe }).to_string())
}

#[no_mangle]
pub extern "system" fn Java_app_retunl_vpn_RetunlVpnService_prepareTile(
    mut env: JNIEnv,
    _service: JObject,
    dir: JString,
) -> jstring {
    let result = (|| {
        let path: String = env.get_string(&dir).map_err(|e| e.to_string())?.into();
        runtime()?.block_on(prepare(PathBuf::from(path)))
    })();
    let json = result.unwrap_or_else(|error| serde_json::json!({ "error": error }).to_string());
    env.new_string(json).map(JString::into_raw).unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_app_retunl_vpn_RetunlVpnService_tileAddresses(
    env: JNIEnv,
    _service: JObject,
) -> jstring {
    let probe = locked(&PROBE).take();
    let text = match (probe, runtime()) {
        (Some(p), Ok(rt)) => rt.block_on(p.measure()),
        _ => String::new(),
    };
    env.new_string(text).map(JString::into_raw).unwrap_or_default()
}
