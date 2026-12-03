use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use retunl_core::links::ParsedLink;
use retunl_core::util::{new_id, now_unix};
use retunl_core::{AppData, Profile, Route};
use tauri::AppHandle;

use crate::engine::{Engine, StartRequest};
use crate::paths::Paths;
use crate::probe::Latency;
use crate::speed::SpeedResult;
#[cfg(desktop)]
use crate::tray::Tray;
use crate::util::locked;
use crate::{fetch, store};

pub struct AppState {
    pub paths: Paths,
    pub data: Mutex<AppData>,
    pub engine: Arc<Engine>,
    pub http: reqwest::Client,
    pub elevated: bool,
    pub latency: Mutex<HashMap<String, Latency>>,
    pub icons: Mutex<HashMap<String, Option<String>>>,
    pub reload_gen: AtomicU64,
    pub handle: OnceLock<AppHandle>,
    #[cfg(desktop)]
    pub tray: Mutex<Option<Tray>>,
    pub warning: Mutex<Option<String>>,
    /// Started by autostart / minimized: keep the window in the tray.
    pub hidden_launch: bool,
    pub update_on_ready: Mutex<Option<String>>,
    pub speed: Mutex<Option<SpeedResult>>,
    /// Held while a speed test runs.
    pub speed_lock: tokio::sync::Mutex<()>,
    /// «Мои серверы»
    pub admin: crate::admin::Admin,
}

impl AppState {
    pub fn new(paths: Paths, data: AppData, warning: Option<String>, hidden_launch: bool) -> AppState {
        let engine = Arc::new(Engine::new(Some(paths.data_dir.join("stats.json"))));
        let admin = crate::admin::Admin::new(paths.data_dir.join("my-servers.json"));
        AppState {
            hidden_launch,
            update_on_ready: Mutex::new(None),
            paths,
            data: Mutex::new(data),
            engine,
            http: fetch::http_client(),
            elevated: crate::sys::is_elevated(),
            latency: Mutex::new(HashMap::new()),
            icons: Mutex::new(HashMap::new()),
            reload_gen: AtomicU64::new(0),
            handle: OnceLock::new(),
            #[cfg(desktop)]
            tray: Mutex::new(None),
            warning: Mutex::new(warning),
            speed: Mutex::new(None),
            speed_lock: tokio::sync::Mutex::new(()),
            admin,
        }
    }

    pub fn snapshot(&self) -> AppData {
        locked(&self.data).clone()
    }

    /// Change data and save it; nothing changes if `f` fails or saving fails.
    pub fn mutate<R>(&self, f: impl FnOnce(&mut AppData) -> Result<R, String>) -> Result<R, String> {
        let mut guard = locked(&self.data);
        let mut copy = guard.clone();
        let r = f(&mut copy)?;
        store::save(&self.paths.data_file(), &copy).map_err(|e| format!("Не удалось сохранить данные: {e}"))?;
        *guard = copy;
        Ok(r)
    }

    pub fn start_request(&self) -> StartRequest {
        StartRequest { data: self.snapshot(), paths: self.paths.clone(), http: self.http.clone(), elevated: self.elevated }
    }

    pub async fn connect(&self) -> Result<(), String> {
        let r = self.engine.start(self.start_request()).await;
        if let Err(e) = &r {
            if e == crate::engine::NEED_ADMIN {
                if let Some(h) = self.handle.get() {
                    use tauri::Emitter;
                    let _ = h.emit("need-admin", ());
                }
            } else if crate::engine::is_cisco_login(e) {
                if let Some(h) = self.handle.get() {
                    use tauri::Emitter;
                    let id = e.split_once(':').map(|(_, id)| id).unwrap_or_default();
                    let _ = h.emit("cisco-login", id);
                }
            }
        }
        r
    }

    /// Apply changed settings to a running connection (debounced restart).
    pub fn request_reload(self: &Arc<Self>) {
        let gen = self.reload_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let me = self.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            if me.reload_gen.load(Ordering::SeqCst) != gen || !me.engine.is_active() {
                return;
            }
            me.engine.log_app("INFO", "Применяю изменения — переподключаюсь");
            me.engine.stop().await;
            let _ = me.connect().await;
        });
    }
}

/// Add imported servers. Exact duplicates are skipped. Returns (added ids, duplicates).
pub fn add_profiles(data: &mut AppData, items: Vec<ParsedLink>, subscription: Option<&str>, links: &[Option<String>]) -> (Vec<String>, usize) {
    let mut added = Vec::new();
    let mut dups = 0;
    for (i, item) in items.into_iter().enumerate() {
        if data.profiles.iter().any(|p| p.outbound == item.outbound) {
            dups += 1;
            continue;
        }
        let id = new_id();
        data.profiles.push(Profile {
            subscription: subscription.map(str::to_string),
            link: links.get(i).cloned().flatten(),
            created_at: now_unix(),
            ..Profile::new(id.clone(), item.name, item.outbound)
        });
        added.push(id);
    }
    if data.settings.active_profile.as_ref().and_then(|id| data.profile(id)).is_none() {
        data.settings.active_profile = added.first().cloned();
    }
    (added, dups)
}

/// Replace a subscription's servers, keeping ids of servers that stayed
/// (so the selected server and rules keep pointing at them).
pub fn merge_subscription(data: &mut AppData, sub_id: &str, items: Vec<ParsedLink>) -> (usize, usize, usize) {
    let old: Vec<Profile> = data.profiles.iter().filter(|p| p.subscription.as_deref() == Some(sub_id)).cloned().collect();
    let key = |o: &serde_json::Value| {
        (
            o.get("type").cloned(),
            o.get("server").cloned().or_else(|| o.pointer("/peers/0/address").cloned()),
            o.get("server_port").cloned().or_else(|| o.pointer("/peers/0/port").cloned()),
        )
    };
    let mut used = std::collections::HashSet::new();
    let mut fresh = Vec::new();
    let (mut added, mut kept) = (0, 0);
    for item in items {
        let remaining = || old.iter().filter(|p| !used.contains(&p.id));
        let named = remaining().find(|p| p.name == item.name);
        // Legacy imports could all be named "AmneziaWG", even for different
        // clients of the same endpoint. An unchanged tunnel identifies the node.
        let matched = if item.outbound["type"] == "wireguard" && named.is_none_or(|p| p.outbound != item.outbound) {
            remaining().find(|p| p.outbound == item.outbound).or(named)
        } else {
            named
        };
        let found = matched.or_else(|| {
            let endpoint = key(&item.outbound);
            remaining().find(|p| key(&p.outbound) == endpoint)
        });
        let (id, created, wiresock) = match found {
            Some(p) => {
                used.insert(p.id.clone());
                kept += 1;
                (p.id.clone(), p.created_at, p.wiresock.clone())
            }
            None => {
                added += 1;
                (new_id(), now_unix(), None)
            }
        };
        fresh.push(Profile {
            subscription: Some(sub_id.to_string()),
            created_at: created,
            xray: found.filter(|p| p.protocol() == "vless" && item.outbound["type"] == "vless").and_then(|p| p.xray),
            wiresock,
            ..Profile::new(id, item.name, item.outbound)
        });
    }
    let removed: Vec<String> = old.iter().filter(|p| !used.contains(&p.id)).map(|p| p.id.clone()).collect();
    // keep the subscription's block where it was in the list
    let pos = data.profiles.iter().position(|p| p.subscription.as_deref() == Some(sub_id)).unwrap_or(data.profiles.len());
    data.profiles.retain(|p| p.subscription.as_deref() != Some(sub_id));
    let pos = pos.min(data.profiles.len());
    let first_new = fresh.first().map(|p| p.id.clone());
    data.profiles.splice(pos..pos, fresh);
    forget_profiles(data, &removed, first_new);
    (added, kept, removed.len())
}

/// After servers are removed: fix the selected server and rules that used them.
pub fn forget_profiles(data: &mut AppData, removed: &[String], fallback: Option<String>) -> usize {
    if let Some(active) = &data.settings.active_profile {
        if removed.contains(active) {
            data.settings.active_profile = fallback.or_else(|| data.profiles.first().map(|p| p.id.clone()));
        }
    }
    let mut fixed = 0;
    for r in &mut data.rules {
        if let Route::Profile { id } = &r.route {
            if removed.contains(id) {
                r.route = Route::Proxy;
                fixed += 1;
            }
        }
    }
    if let Route::Profile { id } = &data.settings.final_route {
        if removed.contains(id) {
            data.settings.final_route = Route::Proxy;
        }
    }
    fixed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshing_awg_headings_keeps_the_selected_peer_and_its_rules() {
        let node = |addr: &str, heading: &str| {
            let conf = format!("[Interface]\nPrivateKey = test\nAddress = {addr}/32\nJc = 6\n{heading}\n[Peer]\nPublicKey = test\nEndpoint = 192.0.2.1:51820");
            retunl_core::subscription::parse_text(&conf).profiles.pop().unwrap()
        };
        let mut data = AppData::default();
        let old = vec![node("10.8.1.2", ""), node("10.8.1.3", "")];
        merge_subscription(&mut data, "sub", old);
        assert!(data.profiles.iter().all(|p| p.name == "AmneziaWG"));
        let paris = data.profiles[0].id.clone();
        let other = data.profiles[1].id.clone();
        data.settings.active_profile = Some(paris.clone());
        data.rules.push(retunl_core::Rule { route: Route::Profile { id: paris.clone() }, ..Default::default() });

        // Same endpoint, different clients. The provider has reordered them;
        // one still has the old generic name.
        let refreshed = vec![node("10.8.1.3", ""), node("10.8.1.2", "# Париж-Akazukin")];
        assert_eq!(merge_subscription(&mut data, "sub", refreshed), (0, 2, 0));
        assert_eq!(data.profiles[0].id, other);
        assert_eq!(data.profiles[1].id, paris);
        assert_eq!(data.active_profile().unwrap().name, "Париж-Akazukin");
        assert_eq!(data.rules[0].route, Route::Profile { id: paris });
    }

    #[test]
    fn subscription_refresh_keeps_only_explicit_vless_choices() {
        let mut data = AppData::default();
        let servers = || ["one", "two", "three"].map(|name| ParsedLink {
            name: name.to_owned(),
            outbound: serde_json::json!({"type":"vless", "server":name, "server_port":443, "uuid":"id"}),
        });
        merge_subscription(&mut data, "sub", servers().into());
        assert!(data.profiles.iter().all(|p| p.xray.is_none()));
        data.profiles[1].xray = Some(false);
        data.profiles[2].xray = Some(true);
        merge_subscription(&mut data, "sub", servers().into());
        assert_eq!(data.profiles.iter().map(|p| p.xray).collect::<Vec<_>>(), [None, Some(false), Some(true)]);

        let mut changed = servers();
        changed[1].outbound["type"] = "trojan".into();
        merge_subscription(&mut data, "sub", changed.into());
        assert_eq!(data.profiles[1].xray, None);
    }
}
