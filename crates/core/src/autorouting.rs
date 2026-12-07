//! Destination lists distributed by 3x-ui in subscription routing metadata.
use crate::{singbox, util, Route, Rule};
use serde_json::Value;

/// Return only routing directives, without consuming unrelated share links.
pub fn directive(s: &str) -> Option<&str> {
    let (_, command) = s
        .strip_prefix("happ://")
        .or_else(|| s.strip_prefix("incy://"))?
        .split_once('/')
        .filter(|(kind, _)| matches!(*kind, "routing" | "autorouting"))?;
    Some(
        command
            .strip_prefix("onadd/")
            .or_else(|| command.strip_prefix("add/"))
            .unwrap_or(command),
    )
}

pub fn rules(
    source: &str,
    payload: Option<&str>,
    enabled: Option<&str>,
) -> Result<Vec<Rule>, String> {
    let Some(raw) = payload.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    if enabled.is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off"
        )
    }) || directive(raw) == Some("off")
    {
        return Ok(Vec::new());
    }
    let encoded = directive(raw).unwrap_or(raw);
    let json = if encoded.starts_with('{') {
        encoded.to_owned()
    } else {
        util::b64_decode_str(encoded).ok_or("Автороутинг: повреждён профиль сервера")?
    };
    let value: Value = serde_json::from_str(&json).map_err(|_| "Автороутинг: ожидался JSON")?;
    let profile = value.as_object().ok_or("Автороутинг: ожидался объект")?;
    if !["Block", "Direct", "Proxy"].iter().any(|k| {
        ["Sites", "Ip"]
            .iter()
            .any(|s| profile.contains_key(&format!("{k}{s}")))
    }) {
        return Err("Автороутинг: в профиле нет поддерживаемых списков сайтов или IP".into());
    }
    let order = profile
        .get("RouteOrder")
        .and_then(Value::as_str)
        .unwrap_or("block-direct-proxy")
        .to_ascii_lowercase();
    let mut groups = Vec::new();
    for kind in order.split('-') {
        if groups.contains(&kind) || !matches!(kind, "block" | "direct" | "proxy") {
            return Err("Автороутинг: неизвестный порядок правил".into());
        }
        groups.push(kind);
    }
    if groups.len() != 3 {
        return Err("Автороутинг: неполный порядок правил".into());
    }
    let mut out = Vec::new();
    for kind in groups {
        let (prefix, name, route) = match kind {
            "direct" => ("Direct", "Напрямую", Route::Direct),
            "proxy" => ("Proxy", "Через VPN", Route::Proxy),
            _ => ("Block", "Блокировать", Route::Block),
        };
        let mut r = Rule {
            id: format!("server-route:{source}:{kind}"),
            name: name.into(),
            route,
            enabled: true,
            ..Default::default()
        };
        for field in ["Sites", "Ip"] {
            let Some(entries) = profile.get(&format!("{prefix}{field}")) else {
                continue;
            };
            if entries.is_null() {
                continue;
            }
            for entry in entries.as_array().ok_or("Автороутинг: ожидался список")?
            {
                let item = entry
                    .as_str()
                    .ok_or("Автороутинг: ожидалась строка")?
                    .trim();
                if item.is_empty() {
                    continue;
                }
                if let Some((group, tag)) = item
                    .split_once(':')
                    .filter(|(k, _)| matches!(*k, "geoip" | "geosite"))
                {
                    let tag = format!("{group}-{tag}");
                    crate::rulesets::resolve(&tag)?;
                    r.rule_sets.push(tag);
                } else if field == "Ip" {
                    r.ips.push(singbox::cidr(item)?);
                } else {
                    let domain = item
                        .strip_prefix("regexp:")
                        .map(|s| format!("regex:{s}"))
                        .unwrap_or_else(|| item.to_owned());
                    singbox::domain_matcher(&domain)?;
                    r.domains.push(domain);
                }
            }
        }
        if !r.is_empty() {
            out.push(r);
        }
    }
    Ok(out)
}

pub fn sync(existing: &mut Vec<Rule>, source: &str, fresh: Vec<Rule>) {
    let prefix = format!("server-route:{source}:");
    let mut fresh = fresh;
    for r in &mut fresh {
        if let Some(old) = existing.iter().find(|old| old.id == r.id) {
            r.enabled = old.enabled;
        }
    }
    let mut iter = fresh.into_iter();
    let old = std::mem::take(existing);
    for rule in old {
        if rule.id.starts_with(&prefix) {
            existing.extend(iter.next());
        } else {
            existing.push(rule);
        }
    }
    existing.extend(iter);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refresh_preserves_manual_rules_and_disabled_state() {
        let data =
            r#"{"DirectSites":["domain:example.org","geosite:ru"],"BlockIp":["192.0.2.0/24"]}"#;
        let load = || rules("a", Some(data), None).unwrap();
        let mut list = vec![Rule {
            id: "manual".into(),
            ..Default::default()
        }];
        sync(&mut list, "a", load());
        assert_eq!(list[2].rule_sets, ["geosite-ru"]);
        list[1].enabled = false;
        sync(&mut list, "a", load());
        assert_eq!(list.len(), 3);
        assert!(!list[1].enabled);
        sync(&mut list, "a", rules("a", Some(data), Some("0")).unwrap());
        assert_eq!(list.len(), 1);
    }
}
