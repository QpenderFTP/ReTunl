use std::sync::Arc;
use std::time::{Duration, Instant};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};

use crate::engine::{Phase, Status};
use crate::state::AppState;
use crate::util::locked;

const ICON_ON: &[u8] = include_bytes!("../icons/tray-on.png");
const ICON_OFF: &[u8] = include_bytes!("../icons/tray-off.png");

#[derive(Clone)]
pub struct Tray {
    toggle: MenuItem<Wry>,
    details: MenuItem<Wry>,
    speed: MenuItem<Wry>,
    ips: MenuItem<Wry>,
}

pub fn build(app: &AppHandle) -> tauri::Result<Tray> {
    let show = MenuItem::with_id(app, "show", "Открыть ReTunl", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Подключить", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let info = |id: &str, text: &str| MenuItem::with_id(app, id, text, false, None::<&str>);
    let details = info("details", "Отключено")?;
    let speed = info("speed", "Скорость —")?;
    let ips = info("ips", "IP —")?;
    let compact = MenuItem::with_id(app, "compact", "Мини-панель", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&details, &speed, &ips, &sep, &show, &compact, &toggle, &quit_item])?;
    TrayIconBuilder::with_id("main")
        .icon(Image::from_bytes(ICON_OFF)?)
        .tooltip("ReTunl — отключено")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" | "compact" => {
                let _ = app.emit("compact-mode", event.id().as_ref() == "compact");
                show_main(app);
            }
            "toggle" => toggle_connection(app),
            "quit" => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(Tray { toggle, details, speed, ips })
}

pub fn update(app: &AppHandle, status: &Status) {
    let on = status.phase == Phase::Running;
    let tooltip = match status.phase {
        Phase::Running => match &status.profile {
            Some(p) => format!("ReTunl — подключено ({p})"),
            None => "ReTunl — подключено".to_string(),
        },
        Phase::Starting => "ReTunl — подключаюсь…".into(),
        Phase::Stopping => "ReTunl — отключаюсь…".into(),
        Phase::Failed if status.interrupted => {
            let reason = status.error.as_deref().unwrap_or("Причина неизвестна");
            format!("ReTunl — соединение прервано. {reason}").chars().take(120).collect()
        }
        Phase::Failed => "ReTunl — ошибка подключения".into(),
        Phase::Stopped => "ReTunl — отключено".into(),
    };
    if let Some(tray) = app.tray_by_id("main") {
        if let Ok(img) = Image::from_bytes(if on { ICON_ON } else { ICON_OFF }) {
            let _ = tray.set_icon(Some(img));
        }
        let _ = tray.set_tooltip(Some(&tooltip));
    }
    let state = app.state::<Arc<AppState>>();
    // Menu operations may wait for the UI thread, which also reads the tray.
    let tray = locked(&state.tray).clone();
    if let Some(t) = tray {
        let text = if matches!(status.phase, Phase::Running | Phase::Starting) { "Отключить" } else { "Подключить" };
        let _ = t.toggle.set_text(text);
        let _ = t.details.set_text(tooltip.replace('&', "&&"));
        let _ = t.speed.set_text("Скорость —");
        let _ = t.ips.set_text("IP —");
    }
}

fn rate(bytes: f64) -> String {
    if bytes >= 1_048_576.0 {
        format!("{:.1} МБ/с", bytes / 1_048_576.0)
    } else {
        format!("{:.0} КБ/с", bytes / 1024.0)
    }
}

pub fn monitor(app: AppHandle, state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        let mut previous: Option<(u64, Instant, u64, u64)> = None;
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let Some((id, down, up, ips)) = state.engine.tray_sample().await else {
                previous = None;
                continue;
            };
            let now = Instant::now();
            let speed = match previous.replace((id, now, down, up)) {
                Some((last, at, d, u)) if last == id => {
                    let dt = now.duration_since(at).as_secs_f64().max(0.1);
                    format!("↓ {}  ↑ {}", rate(down.saturating_sub(d) as f64 / dt),
                        rate(up.saturating_sub(u) as f64 / dt))
                }
                _ => "Измеряю скорость…".into(),
            };
            let h = app.clone();
            let _ = app.run_on_main_thread(move || {
                let state = h.state::<Arc<AppState>>();
                if !state.engine.is_current(id) { return; }
                let status = state.engine.status();
                if status.phase != Phase::Running { return; }
                let name = status.profile.as_deref().unwrap_or("Подключено");
                if let Some(t) = locked(&state.tray).as_ref() {
                    let _ = t.speed.set_text(&speed);
                    let _ = t.ips.set_text(ips.as_deref().unwrap_or("IP —"));
                }
                if let Some(tray) = h.tray_by_id("main") {
                    let name: String = name.chars().take(32).collect();
                    let mut tip = format!("ReTunl · {name}\n{speed}");
                    if let Some(ips) = ips {
                        if tip.encode_utf16().count() + ips.len() < 126 {
                            tip.push('\n');
                            tip.push_str(&ips);
                        }
                    }
                    let _ = tray.set_tooltip(Some(tip));
                }
            });
        }
    });
}

pub fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn toggle_connection(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>().inner().clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if state.engine.is_active() {
            state.engine.stop().await;
        } else if let Err(e) = state.connect().await {
            if crate::api::is_need_admin(&e) || crate::engine::is_cisco_login(&e) {
                show_main(&app);
            }
        }
    });
}

fn quit(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>().inner().clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        state.engine.stop().await;
        app.exit(0);
    });
}
