//! Optional single measurement on both paths of the running core. Never
//! establish a second WireGuard session or depend on the OS proxy setting.
use std::{net::IpAddr, time::Duration};

use retunl_core::{singbox::Built, AppData, Route};
use serde_json::json;

pub struct Probe {
    port: u16,
    password: String,
}

impl Probe {
    pub fn configure(built: &mut Built, data: &AppData) -> Option<Self> {
        if !data.settings.tray_ips {
            return None;
        }
        let id = match &data.settings.final_route {
            Route::Profile { id } => id,
            _ => data.settings.active_profile.as_ref()?,
        };
        let (tag, _) = built.tags.iter().find(|(_, value)| *value == id)?;
        let port = crate::probe::free_port().ok()?;
        if port == data.settings.controller_port || port == data.settings.mixed_port {
            return None;
        }
        let password = uuid::Uuid::new_v4().simple().to_string();
        let inbound = "retunl-ip-check";
        built.config["inbounds"].as_array_mut()?.push(json!({
            "type": "http", "tag": inbound, "listen": "127.0.0.1", "listen_port": port,
            "users": [{"username":"before","password":password},{"username":"after","password":password}]
        }));
        // No other destination, port or protocol is reachable on this listener.
        built.config["route"]["rules"].as_array_mut()?.splice(0..0, [
            json!({"inbound":inbound,"auth_user":"before","ip_cidr":"1.1.1.1/32","port":443,"network":"tcp","action":"route","outbound":"direct"}),
            json!({"inbound":inbound,"auth_user":"after","ip_cidr":"1.1.1.1/32","port":443,"network":"tcp","action":"route","outbound":tag}),
            json!({"inbound":inbound,"action":"reject"}),
        ]);
        Some(Self { port, password })
    }

    async fn lookup(&self, user: &str) -> Option<IpAddr> {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", self.port))
            .ok()?.basic_auth(user, &self.password);
        let client = reqwest::Client::builder().no_proxy().proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6)).build().ok()?;
        let body = client.get("https://1.1.1.1/cdn-cgi/trace").send().await.ok()?
            .error_for_status().ok()?.text().await.ok()?;
        body.lines().find_map(|s| s.strip_prefix("ip="))?.trim().parse().ok()
    }

    pub async fn measure(self) -> String {
        let (a, b) = tokio::join!(self.lookup("before"), self.lookup("after"));
        let show = |v: Option<IpAddr>| v.map(|ip| ip.to_string()).unwrap_or_else(|| "—".into());
        format!("Вход {} · Выход {}", show(a), show(b))
    }
}
