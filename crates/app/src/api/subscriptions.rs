//! Subscriptions: lists of servers kept up to date from an address.

use std::sync::Arc;

use retunl_core::subscription;
use retunl_core::util::{new_id, now_unix};
use retunl_core::Subscription;

use super::import::{ImportErr, ImportSummary};
use super::{St, R};
use crate::fetch;
use crate::state::{forget_profiles, merge_subscription, AppState};

const SUB_USER_AGENT: &str = "v2rayN/7.10 ReTunl/0.1";

fn host_of(url: &str) -> String {
    url.split("://").nth(1).and_then(|r| r.split(['/', '?', '#']).next()).unwrap_or(url).to_string()
}

async fn server_rules(http: &reqwest::Client, id: &str, resp: &fetch::SubResponse, body: Option<&str>) -> R<Vec<retunl_core::Rule>> {
    let payload = resp.routing.as_deref().or(body);
    let flag = resp.routing_enable.as_deref();
    if flag.is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "0" | "off" | "false")) {
        return Ok(Vec::new());
    }
    let source = payload.and_then(retunl_core::autorouting::directive);
    if let Some(url) = source.filter(|s| s.starts_with("https://") || s.starts_with("http://")) {
        let mut response = http.get(url).timeout(std::time::Duration::from_secs(20)).send().await
            .and_then(|r| r.error_for_status()).map_err(|_| "Не удалось загрузить профиль автороутинга")?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "Не удалось прочитать профиль автороутинга")? {
            if bytes.len() + chunk.len() > 2 * 1024 * 1024 {return Err("Профиль автороутинга превышает 2 МиБ".into());}
            bytes.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "Неверная кодировка профиля автороутинга")?;
        return retunl_core::autorouting::rules(id, Some(text.trim_start_matches('\u{feff}')), flag);
    }
    retunl_core::autorouting::rules(id, payload, flag)
}

fn subscription_warning(warnings: &[String], skipped: usize) -> Option<String> {
    let mut messages = warnings.to_vec();
    if skipped > 0 {
        messages.push(format!("Не удалось разобрать записей: {skipped}"));
    }
    (!messages.is_empty()).then(|| messages.join(" · "))
}

async fn load_subscription(http: &reqwest::Client, url: &str) -> R<(fetch::SubResponse, subscription::ImportResult)> {
    let resp = fetch::subscription(http, url, SUB_USER_AGENT).await?;
    let parsed = subscription::parse_text(&resp.body);
    if parsed.profiles.is_empty() {
        return Err("Ответ не содержит поддерживаемых серверов".into());
    }
    Ok((resp, parsed))
}

async fn resolve_subscription(http: &reqwest::Client, url: &str) -> R<(String, fetch::SubResponse, subscription::ImportResult)> {
    if let Some(address) = url.strip_prefix("http://") {
        let secure = format!("https://{address}");
        let plain_check = load_subscription(http, url);
        let secure_check = load_subscription(http, &secure);
        tokio::pin!(plain_check, secure_check);
        let result = tokio::select! {
            biased;
            result = &mut plain_check => match result {
                Ok((resp, parsed)) => return Ok((url.to_owned(), resp, parsed)),
                Err(err) => secure_check.await.map_err(|tls| format!("HTTP: {err}. HTTPS: {tls}")),
            },
            result = &mut secure_check => {
                let plain = plain_check.await;
                match plain {
                    Ok((resp, parsed)) => return Ok((url.to_owned(), resp, parsed)),
                    Err(err) => result.map_err(|tls| format!("HTTP: {err}. HTTPS: {tls}")),
                }
            }
        };
        let (resp, parsed) = result?;
        return Ok((secure.clone(), resp, parsed));
    }
    if !url.starts_with("https://") {
        return Err("Укажите адрес подписки с http:// или https://".into());
    }
    let (resp, parsed) = load_subscription(http, url).await?;
    Ok((url.to_owned(), resp, parsed))
}

pub(super) async fn add(st: &Arc<AppState>, url: String, name: Option<String>) -> R<ImportSummary> {
    let url = url.trim();
    if let Some(existing) = st.snapshot().subscriptions.iter().find(|s| s.url == url) {
        return update(st, &existing.id).await;
    }
    let (url, resp, parsed) = resolve_subscription(&st.http, url).await?;
    if let Some(existing) = st.snapshot().subscriptions.iter().find(|s| s.url == url) {
        return update(st, &existing.id).await;
    }
    let id = new_id();
    let rules = server_rules(&st.http, &id, &resp, parsed.routing.as_deref()).await;
    let sub_name = name.filter(|n| !n.trim().is_empty()).or(resp.title).unwrap_or_else(|| host_of(&url));
    let names: Vec<String> = parsed.profiles.iter().map(|p| p.name.clone()).collect();
    let errors = parsed.errors.iter().map(|(w, e)| ImportErr { what: w.clone(), error: e.clone() }).collect();
    let profiles = parsed.profiles;

    let warnings: Vec<_> = rules.as_ref().err().cloned().into_iter().collect();
    let last_error = subscription_warning(&warnings, parsed.errors.len());
    let sid = id.clone();
    st.mutate(move |d| {
        d.subscriptions.push(Subscription {
            id: sid.clone(),
            name: sub_name,
            url,
            updated_at: Some(now_unix()),
            info: resp.info,
            last_error,
        });
        if let Ok(rules) = rules { retunl_core::autorouting::sync(&mut d.rules, &sid, rules); }
        merge_subscription(d, &sid, profiles);
        if d.active_profile().is_none() {
            d.settings.active_profile = d.profiles.iter().find(|p| p.subscription.as_deref() == Some(&sid)).map(|p| p.id.clone());
        }
        Ok(())
    })?;
    st.request_reload();
    Ok(ImportSummary { names, errors, warnings, subscriptions: vec![id], ..Default::default() })
}

async fn update(st: &Arc<AppState>, id: &str) -> R<ImportSummary> {
    let sub = st.snapshot().subscriptions.into_iter().find(|s| s.id == id).ok_or("Подписка не найдена")?;
    let result = resolve_subscription(&st.http, &sub.url).await;
    let (url, resp, parsed) = match result {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("Подписка «{}»: {e}", sub.name);
            let _ = st.mutate(|d| {
                if let Some(s) = d.subscriptions.iter_mut().find(|s| s.id == sub.id) {
                    s.last_error = Some(e.clone());
                }
                Ok(())
            });
            return Err(msg);
        }
    };
    let names: Vec<String> = parsed.profiles.iter().map(|p| p.name.clone()).collect();
    let errors = parsed.errors.iter().map(|(w, e)| ImportErr { what: w.clone(), error: e.clone() }).collect();
    let profiles = parsed.profiles;
    let rules = server_rules(&st.http, &sub.id, &resp, parsed.routing.as_deref()).await;
    let warnings: Vec<_> = rules.as_ref().err().cloned().into_iter().collect();
    let last_error = subscription_warning(&warnings, parsed.errors.len());
    let active_before = st.snapshot().settings.active_profile;
    st.mutate(|d| {
        if !d.subscriptions.iter().any(|s| s.id == sub.id) { return Err("Подписка удалена".into()); }
        if let Ok(rules) = rules { retunl_core::autorouting::sync(&mut d.rules, &sub.id, rules); }
        merge_subscription(d, &sub.id, profiles);
        if let Some(s) = d.subscriptions.iter_mut().find(|s| s.id == sub.id) {
            s.url = url;
            s.updated_at = Some(now_unix());
            s.last_error = last_error;
            if resp.info.is_some() {
                s.info = resp.info;
            }
        }
        Ok(())
    })?;
    if st.snapshot().settings.active_profile != active_before || st.engine.is_active() {
        st.request_reload();
    }
    Ok(ImportSummary { names, errors, warnings, subscriptions: vec![sub.id], ..Default::default() })
}

pub async fn update_for(st: &Arc<AppState>, id: &str) -> R<()> {
    let result = update(st, id).await?;
    if let Some(warning) = subscription_warning(&result.warnings, result.errors.len()) { return Err(warning); }
    Ok(())
}

#[tauri::command]
pub async fn add_subscription(st: St<'_>, url: String, name: Option<String>) -> R<ImportSummary> {
    add(st.inner(), url, name).await
}

#[tauri::command]
pub async fn update_subscription(st: St<'_>, id: String) -> R<ImportSummary> {
    update(st.inner(), &id).await
}

#[tauri::command]
pub async fn update_all_subscriptions(st: St<'_>) -> R<Vec<String>> {
    let mut errors = Vec::new();
    for s in st.snapshot().subscriptions {
        if let Err(e) = update_for(st.inner(), &s.id).await {
            errors.push(e);
        }
    }
    Ok(errors)
}

#[tauri::command]
pub fn rename_subscription(st: St<'_>, id: String, name: String) -> R<()> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Название не может быть пустым".into());
    }
    st.mutate(|d| {
        let s = d.subscriptions.iter_mut().find(|s| s.id == id).ok_or("Подписка не найдена")?;
        s.name = name;
        Ok(())
    })
}

#[tauri::command]
pub fn delete_subscription(st: St<'_>, id: String) -> R<()> {
    st.mutate(|d| {
        let removed: Vec<String> = d.profiles.iter().filter(|p| p.subscription.as_deref() == Some(&id)).map(|p| p.id.clone()).collect();
        d.profiles.retain(|p| p.subscription.as_deref() != Some(&id));
        retunl_core::autorouting::sync(&mut d.rules, &id, Vec::new());
        d.subscriptions.retain(|s| s.id != id);
        forget_profiles(d, &removed, None);
        Ok(())
    })?;
    st.request_reload();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn partial_import_warns_and_clean_refresh_clears_it() {
        assert!(subscription_warning(&[], 1).unwrap().contains('1'));
        assert!(subscription_warning(&["Ошибка правил".into()], 2).unwrap().contains("Ошибка правил"));
        assert!(subscription_warning(&[], 0).is_none());
    }

    #[tokio::test]
    async fn html_over_http_also_checks_https() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut saw_tls = false;
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut buf = [0; 1024];
                let n = stream.read(&mut buf).unwrap();
                if buf[..n].starts_with(b"GET /sub?token=test ") {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n<html/>").unwrap();
                } else {
                    assert_eq!(buf[0], 0x16);
                    saw_tls = true;
                }
            }
            assert!(saw_tls);
        });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let error = resolve_subscription(&http, &format!("http://{addr}/sub?token=test")).await.err().unwrap();
        assert!(error.contains("HTTP: Ответ не содержит"));
        assert!(error.contains("HTTPS:"));
        server.join().unwrap();
    }
    #[tokio::test]
    async fn downloads_external_autorouting_when_importing_a_subscription() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for path in ["/sub", "/rules"] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut req = [0; 2048];
                let n = socket.read(&mut req).unwrap();
                assert!(String::from_utf8_lossy(&req[..n]).starts_with(&format!("GET {path} ")));
                let (header, body) = if path == "/sub" {
                    (format!("autorouting: incy://autorouting/onadd/http://{addr}/rules\r\n"),
                     "vless://7ef29c14-680a-4a42-8801-6f05fcd73474@example.org:443#VPN")
                } else {
                    (String::new(), r#"{"ProxySites":["domain:example.org"],"DirectIp":["192.0.2.0/24"]}"#)
                };
                write!(socket,"HTTP/1.1 200 OK\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            }
        });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = fetch::subscription(&http,&format!("http://{addr}/sub"),SUB_USER_AGENT).await.unwrap();
        assert_eq!(subscription::parse_text(&response.body).profiles.len(),1);
        let imported = server_rules(&http,"demo",&response,None).await.unwrap();
        assert_eq!(imported.len(),2);
        assert_eq!(imported[0].ips,["192.0.2.0/24"]);
        assert_eq!(imported[1].domains,["domain:example.org"]);
        server.join().unwrap();
    }
}
