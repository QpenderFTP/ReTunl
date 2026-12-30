//! Turning profiles, rules and settings into a sing-box 1.14 config.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::awg::{self, CoreKind, CoreNeed, CorePref};
use crate::dns;
use crate::model::*;
use crate::rulesets::{self, RuleSetKind, RuleSetSource};
use crate::util::{is_ip, re_escape, strip_suffix_ci, Os};
use crate::wgconf;

pub const TAG_DIRECT: &str = "direct";
pub const DNS_DIRECT: &str = "dns-direct";
pub const DNS_REMOTE: &str = "dns-remote";
pub const DNS_BOOTSTRAP: &str = "dns-bootstrap";
const BOOTSTRAP_SERVER: &str = "77.88.8.8";
const RESERVED_TAGS: &[&str] = &[TAG_DIRECT, "tun-in", "mixed-in", "block", "dns"];

#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Folder with downloaded `.srs` files.
    pub ruleset_dir: PathBuf,
    pub controller_secret: String,
    pub cache_file: Option<PathBuf>,
    /// sing-box-lx is installed (AmneziaWG, XHTTP).
    pub extended_available: bool,
    /// TUN with strict route: send direct DNS to a known public resolver over
    /// TLS (port 853). Strict route on Windows blocks DNS port 53 outside the
    /// tunnel, and on some PCs that catches sing-box's own queries too. The
    /// engine sets it after checking that the resolver answers on 853.
    pub direct_dns_tls: bool,
    /// Windows: the server that goes through WireSock ([`wiresock_profile`]).
    pub wiresock: Option<WireSockLink>,
}

/// Program name of the second sing-box that WireSock tunnels (a copy of the core).
pub const WIRESOCK_HELPER: &str = "retunl-wiresock-out";

/// How the main core reaches a WireGuard server that WireSock runs:
///
/// ```text
/// programs → sing-box (rules) → SOCKS 127.0.0.1:port → helper → WireSock → server
/// ```
///
/// WireSock tunnels only the helper ([`WIRESOCK_HELPER`]), a sing-box that
/// sends everything straight out through the network adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct WireSockLink {
    pub profile_id: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// The server's addresses (CIDR): kept out of the virtual adapter, so
    /// WireSock keeps sending to them through the network adapter.
    pub keep_out: Vec<String>,
}

impl WireSockLink {
    /// The SOCKS outbound that stands in for the server.
    pub fn outbound(&self, tag: &str) -> Value {
        json!({
            "type": "socks",
            "tag": tag,
            "server": "127.0.0.1",
            "server_port": self.port,
            "version": "5",
            "username": self.username,
            "password": self.password,
        })
    }
}

fn dns_strategy(s: &Settings) -> &'static str {
    if s.ipv6 {
        "prefer_ipv4"
    } else {
        "ipv4_only"
    }
}

/// A DNS server given by name needs another one to find its address.
fn needs_bootstrap(server: &Value) -> bool {
    server.get("domain_resolver").is_some()
}

/// The resolver that finds the addresses of DNS servers given by name.
fn bootstrap_dns(tls: bool) -> Value {
    json!({"type": if tls { "tls" } else { "udp" }, "tag": DNS_BOOTSTRAP, "server": BOOTSTRAP_SERVER})
}

/// `spec` as it is, or with `tls` the same public resolver on its TLS port
/// (853), when it is one we know has it.
fn over_tls(spec: &str, tls: bool) -> String {
    match dns::dot_ip(spec) {
        Some(ip) if tls => format!("tls://{ip}"),
        _ => spec.to_string(),
    }
}

/// Ids of the servers some route uses: the default one or an enabled rule.
fn used_ids(data: &AppData) -> Vec<&str> {
    let mut ids: Vec<&str> = Vec::new();
    let routes = std::iter::once(&data.settings.final_route)
        .chain(data.rules.iter().filter(|r| r.enabled && !r.is_empty()).map(|r| &r.route));
    for route in routes {
        match route {
            Route::Proxy => ids.extend(data.settings.active_profile.as_deref()),
            Route::Profile { id } => ids.push(id),
            Route::Direct | Route::Block => {}
        }
    }
    ids
}

/// The servers some route uses, in the order of the list.
pub fn used_profiles(data: &AppData) -> Vec<&Profile> {
    let ids = used_ids(data);
    data.profiles.iter().filter(|p| ids.contains(&p.id.as_str())).collect()
}

/// The server that goes through WireSock: one switched to it that some route
/// uses, the selected server first. WireSock runs one tunnel at a time.
pub fn wiresock_profile(data: &AppData) -> Option<&Profile> {
    let ids = used_ids(data);
    let used = |p: &&Profile| p.uses_wiresock() && ids.contains(&p.id.as_str());
    data.active_profile().filter(used).or_else(|| data.profiles.iter().find(used))
}

/// Config of the helper sing-box: a local proxy (SOCKS for the main core,
/// HTTP for ReTunl's own check) that sends everything straight out. `iface`
/// binds it to the network adapter: WireSock catches packets there, and
/// ReTunl's own virtual adapter must not get them. Its DNS is «DNS через
/// VPN»: the queries go through WireSock too.
pub fn build_wiresock_helper(settings: &Settings, link: &WireSockLink, iface: Option<&str>) -> Res<Value> {
    // strict route closes port 53 outside the virtual adapter: the same resolver over TLS
    let strict = settings.mode == InboundMode::Tun && settings.tun.strict_route;
    let remote = dns::server(&over_tls(&settings.dns.remote, strict), DNS_REMOTE, None, DNS_BOOTSTRAP)
        .map_err(|e| BuildError(format!("DNS через VPN: {e}")))?;
    let mut servers = vec![remote.clone()];
    if needs_bootstrap(&remote) {
        servers.push(bootstrap_dns(false));
    }
    let mut route = json!({"final": TAG_DIRECT, "default_domain_resolver": DNS_REMOTE});
    match iface.map(str::trim).filter(|i| !i.is_empty()) {
        Some(i) => route["default_interface"] = json!(i),
        None => route["auto_detect_interface"] = json!(true),
    }
    Ok(json!({
        "log": {"level": "warn", "timestamp": true},
        "dns": {"servers": servers, "final": DNS_REMOTE, "strategy": dns_strategy(settings)},
        "inbounds": [{
            "type": "mixed",
            "tag": "proxy-in",
            "listen": "127.0.0.1",
            "listen_port": link.port,
            "users": [{"username": link.username, "password": link.password}],
        }],
        "outbounds": [{"type": "direct", "tag": TAG_DIRECT}],
        "route": route,
    }))
}

#[derive(Debug, Clone)]
pub struct Built {
    pub config: Value,
    /// Core this config is written for.
    pub core: CoreKind,
    /// Outbound tag → profile id.
    pub tags: HashMap<String, String>,
    /// Rule sets that must exist in `ruleset_dir` before starting.
    pub rule_sets: Vec<RuleSetSource>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq)]
#[error("{0}")]
pub struct BuildError(pub String);

type Res<T> = Result<T, BuildError>;

fn err<T>(msg: impl Into<String>) -> Res<T> {
    Err(BuildError(msg.into()))
}

#[derive(Debug, Clone, PartialEq)]
enum Target {
    Outbound(String),
    Reject,
}

impl Target {
    /// The tag of the server this sends to, unless it is direct or a block.
    fn server(&self) -> Option<&str> {
        match self {
            Target::Outbound(tag) if tag != TAG_DIRECT => Some(tag),
            _ => None,
        }
    }
}

struct Ctx<'a> {
    data: &'a AppData,
    os: Os,
    /// profile id → tag
    tag_of: HashMap<String, String>,
    used_tags: HashSet<String>,
    rule_sets: BTreeMap<String, RuleSetSource>,
    warnings: Vec<String>,
}

impl<'a> Ctx<'a> {
    fn new(data: &'a AppData, os: Os) -> Ctx<'a> {
        Ctx { data, os, tag_of: HashMap::new(), used_tags: HashSet::new(), rule_sets: BTreeMap::new(), warnings: Vec::new() }
    }

    fn tag_for(&mut self, profile: &Profile) -> String {
        if let Some(t) = self.tag_of.get(&profile.id) {
            return t.clone();
        }
        let base = profile.name.trim();
        let base = if base.is_empty() { profile.protocol().to_string() } else { base.to_string() };
        let mut tag = base.clone();
        let mut n = 2;
        while self.used_tags.contains(&tag) || RESERVED_TAGS.contains(&tag.as_str()) || tag.starts_with("dns-") {
            tag = format!("{base} #{n}");
            n += 1;
        }
        self.used_tags.insert(tag.clone());
        self.tag_of.insert(profile.id.clone(), tag.clone());
        tag
    }

    fn target(&mut self, route: &Route, what: &str) -> Res<Target> {
        match route {
            Route::Direct => Ok(Target::Outbound(TAG_DIRECT.into())),
            Route::Block => Ok(Target::Reject),
            Route::Proxy => match self.data.active_profile() {
                Some(p) => Ok(Target::Outbound(self.tag_for(p))),
                None => err(format!("{what} идёт «через VPN», но сервер не выбран. Выберите сервер на вкладке «Серверы».")),
            },
            Route::Profile { id } => match self.data.profile(id) {
                Some(p) => Ok(Target::Outbound(self.tag_for(p))),
                None => err(format!("{what} ссылается на удалённый сервер. Выберите другой сервер в правиле.")),
            },
        }
    }

    fn rule_set_tag(&mut self, entry: &str, rule_name: &str) -> Res<(String, RuleSetKind)> {
        let src = rulesets::resolve(entry).map_err(|e| BuildError(format!("Правило «{rule_name}»: {e}")))?;
        let out = (src.tag.clone(), src.kind);
        self.rule_sets.entry(src.tag.clone()).or_insert(src);
        Ok(out)
    }
}

/// Matcher fields of one user rule, split the way sing-box combines them.
#[derive(Default)]
struct Parts {
    /// process_path_regex, or package_name on Android ([`Parts::app_field`])
    apps: Vec<String>,
    app_field: &'static str,
    /// field → values (domain, domain_suffix, domain_keyword, domain_regex, ip_cidr, rule_set)
    dest: BTreeMap<&'static str, Vec<String>>,
    /// Domain-type rule sets (usable in DNS rules).
    domain_sets: Vec<String>,
    ports: Vec<u16>,
    port_ranges: Vec<String>,
    network: Option<String>,
}

impl Parts {
    fn has_dest(&self) -> bool {
        self.dest.values().any(|v| !v.is_empty())
    }
    fn has_filters(&self) -> bool {
        !self.ports.is_empty() || !self.port_ranges.is_empty() || self.network.is_some()
    }
    fn push(&mut self, field: &'static str, v: String) {
        let list = self.dest.entry(field).or_default();
        if !list.contains(&v) {
            list.push(v);
        }
    }
    fn write_filters(&self, m: &mut Map<String, Value>) {
        if !self.ports.is_empty() {
            m.insert("port".into(), json!(self.ports));
        }
        if !self.port_ranges.is_empty() {
            m.insert("port_range".into(), json!(self.port_ranges));
        }
        if let Some(n) = &self.network {
            m.insert("network".into(), json!([n]));
        }
    }
    fn write_apps(&self, m: &mut Map<String, Value>) {
        if !self.apps.is_empty() {
            let field = if self.app_field.is_empty() { "process_path_regex" } else { self.app_field };
            m.insert(field.into(), json!(self.apps));
        }
    }
    fn write_dest(&self, m: &mut Map<String, Value>) {
        for (k, v) in &self.dest {
            if !v.is_empty() {
                m.insert((*k).into(), json!(v));
            }
        }
    }
}

/// A user rule ready for the config: what it matches and where it sends.
struct UserRule {
    parts: Parts,
    match_all: bool,
    target: Target,
}

/// How an app entry matches the program's full path.
enum AppMatch {
    /// a program name (escaped), merged with others into one expression
    Name(String),
    /// a whole regex: an exact path or a folder
    Regex(String),
    /// an Android app package, matched exactly
    Package(String),
}

/// `org.telegram.messenger`: what Android calls an app.
pub fn is_package_name(s: &str) -> bool {
    let mut parts = 0;
    for part in s.split('.') {
        let mut chars = part.chars();
        let ok_first = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
        if !ok_first || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        parts += 1;
    }
    parts >= 2
}

fn has_app_suffix(s: &str) -> bool {
    strip_suffix_ci(s, ".app").len() < s.len()
}

fn app_match(entry: &str, os: Os) -> Result<AppMatch, String> {
    let raw = entry.trim().trim_matches('"');
    if raw.is_empty() {
        return Err("пустое имя программы".into());
    }
    let not_app = || format!("«{entry}» — не похоже на программу");
    match os {
        // A program from a rule made on a computer stays as it is: it matches
        // no app here, so the rule does not suddenly catch everything.
        Os::Android => Ok(AppMatch::Package(raw.to_string())),
        Os::Windows => {
            // a macOS path or bundle from a rule made on a Mac: keep the program name
            let unix = raw.trim_end_matches('/');
            if (raw.starts_with('/') && !raw.starts_with("//")) || has_app_suffix(unix) {
                let base = strip_suffix_ci(unix.rsplit('/').next().unwrap_or(""), ".app");
                if base.is_empty() {
                    return Err(not_app());
                }
                return Ok(AppMatch::Name(re_escape(&format!("{base}.exe"))));
            }
            let e = raw.replace('/', "\\");
            if e.ends_with('\\') {
                // a folder and everything inside it
                return Ok(AppMatch::Regex(format!("(?i)^{}", re_escape(&e))));
            }
            if e.contains('\\') {
                return Ok(AppMatch::Regex(format!("(?i)^{}$", re_escape(&e))));
            }
            let name = if e.contains('.') { e } else { format!("{e}.exe") };
            Ok(AppMatch::Name(re_escape(&name)))
        }
        Os::MacOs => {
            // a Windows path or .exe from a rule made on Windows: keep the program name
            if raw.contains('\\') {
                let base = strip_suffix_ci(raw.trim_end_matches('\\').rsplit('\\').next().unwrap_or(""), ".exe");
                if base.is_empty() {
                    return Err(not_app());
                }
                return Ok(AppMatch::Name(re_escape(base)));
            }
            let path = match raw.strip_prefix("~/") {
                Some(rest) => std::env::var("HOME")
                    .map(|h| format!("{}/{rest}", h.trim_end_matches('/')))
                    .unwrap_or_else(|_| raw.to_string()),
                None => raw.to_string(),
            };
            if path.starts_with('/') {
                let dir = path.trim_end_matches('/');
                // a folder or an .app bundle: everything inside, helpers included
                if path.ends_with('/') || has_app_suffix(dir) {
                    return Ok(AppMatch::Regex(format!("(?i)^{}/", re_escape(dir))));
                }
                return Ok(AppMatch::Regex(format!("(?i)^{}$", re_escape(&path))));
            }
            let name = strip_suffix_ci(strip_suffix_ci(raw.trim_end_matches('/'), ".exe"), ".app");
            if name.is_empty() {
                return Err(not_app());
            }
            Ok(AppMatch::Name(re_escape(name)))
        }
    }
}

/// Program names → one regex: the executable itself, and on macOS also
/// anything inside `<name>.app` (Chromium-based apps talk from helper processes).
fn names_regex(names: &[String], os: Os) -> String {
    let joined = if names.len() == 1 { names[0].clone() } else { format!("(?:{})", names.join("|")) };
    match os {
        Os::Windows => format!("(?i)\\\\{joined}$"),
        Os::MacOs => format!("(?i)/{joined}(?:\\.app/|$)"),
        Os::Android => joined,
    }
}

/// One app entry → RE2 regex on the full program path, case-insensitive.
pub fn app_regex(entry: &str) -> Result<String, String> {
    app_regex_for(entry, Os::CURRENT)
}

pub fn app_regex_for(entry: &str, os: Os) -> Result<String, String> {
    Ok(match app_match(entry, os)? {
        AppMatch::Name(n) => names_regex(&[n], os),
        AppMatch::Regex(r) | AppMatch::Package(r) => r,
    })
}

/// `example.com`, `*.example.com`, `full:a.b`, `keyword:x`, `regex:…`, URLs → (field, value).
pub fn domain_matcher(entry: &str) -> Result<(&'static str, String), String> {
    let e = entry.trim();
    if e.is_empty() {
        return Err("пустой домен".into());
    }
    if let Some(r) = e.strip_prefix("regex:") {
        return Ok(("domain_regex", r.trim().to_string()));
    }
    // an IP or a subnet typed into the domain list
    if let Ok(c) = cidr(e) {
        return Ok(("ip_cidr", c));
    }
    let lower = e.to_ascii_lowercase();
    let (field, rest) = if let Some(r) = lower.strip_prefix("full:").or_else(|| lower.strip_prefix('=')) {
        ("domain", r.to_string())
    } else if let Some(r) = lower.strip_prefix("keyword:") {
        ("domain_keyword", r.to_string())
    } else if let Some(r) = lower.strip_prefix("domain:").or_else(|| lower.strip_prefix("suffix:")) {
        ("domain_suffix", r.to_string())
    } else {
        ("domain_suffix", lower.clone())
    };
    // tolerate pasted URLs: https://www.example.com/path → www.example.com
    let mut host = rest.trim().to_string();
    if let Some((_, after)) = host.split_once("://") {
        host = after.to_string();
    }
    let host = host.split(['/', '?', '#']).next().unwrap_or("").to_string();
    let host = match host.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h.to_string(),
        _ => host,
    };
    let host = host.trim_start_matches("*.").trim_start_matches('.').trim_end_matches('.').to_string();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(format!("«{entry}» не похоже на домен"));
    }
    if field == "domain_keyword" {
        return Ok((field, host));
    }
    if is_ip(&host) || host.contains('/') && host.split('/').next().is_some_and(is_ip) {
        return Ok(("ip_cidr", cidr(&host)?));
    }
    // сайт.рф travels as punycode (xn--80aswg.xn--p1ai): sing-box compares that form
    let host = if host.is_ascii() {
        host
    } else {
        idna::domain_to_ascii(&host).map_err(|_| format!("«{entry}» не похоже на домен"))?
    };
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') {
        return Err(format!("«{entry}» не похоже на домен"));
    }
    Ok((field, host))
}

/// `1.2.3.4` → `1.2.3.4/32`; validates `10.0.0.0/8`, `2001:db8::/32`.
pub fn cidr(entry: &str) -> Result<String, String> {
    let e = entry.trim();
    let (ip, prefix) = match e.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (e, None),
    };
    let addr: IpAddr = ip.parse().map_err(|_| format!("«{entry}» — не IP-адрес"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => {
            let n: u8 = p.parse().map_err(|_| format!("неверная маска в «{entry}»"))?;
            if n > max {
                return Err(format!("неверная маска в «{entry}»"));
            }
            n
        }
        None => max,
    };
    Ok(format!("{addr}/{prefix}"))
}

enum PortSpec {
    One(u16),
    Range(String),
}

fn port(entry: &str) -> Result<PortSpec, String> {
    let e = entry.trim();
    if let Some((a, b)) = e.split_once(['-', ':']) {
        let a: u16 = a.trim().parse().map_err(|_| format!("«{entry}» — неверный диапазон портов"))?;
        let b: u16 = b.trim().parse().map_err(|_| format!("«{entry}» — неверный диапазон портов"))?;
        if a > b {
            return Err(format!("«{entry}» — неверный диапазон портов"));
        }
        return Ok(PortSpec::Range(format!("{a}:{b}")));
    }
    e.parse::<u16>().map(PortSpec::One).map_err(|_| format!("«{entry}» — неверный порт"))
}

fn rule_parts(ctx: &mut Ctx, rule: &Rule) -> Res<Parts> {
    let name = if rule.name.trim().is_empty() { "без названия" } else { rule.name.trim() };
    let bad = |e: String| BuildError(format!("Правило «{name}»: {e}"));
    let mut parts = Parts::default();
    let os = ctx.os;
    if os == Os::Android {
        parts.app_field = "package_name";
    }

    let mut names = Vec::new();
    let mut foreign = false;
    for app in &rule.apps {
        // plain program names are merged into one expression
        match app_match(app, os).map_err(bad)? {
            AppMatch::Name(n) => names.push(n),
            AppMatch::Regex(r) => parts.apps.push(r),
            AppMatch::Package(p) => {
                let lower = p.to_ascii_lowercase();
                foreign |= !is_package_name(&p) || lower.ends_with(".exe") || lower.ends_with(".app");
                if !parts.apps.contains(&p) {
                    parts.apps.push(p);
                }
            }
        }
    }
    if !names.is_empty() {
        parts.apps.insert(0, names_regex(&names, os));
    }
    if foreign {
        ctx.warnings.push(format!("Правило «{name}»: программы с компьютера на телефоне ни с чем не совпадут — выберите приложения заново."));
    }
    for d in &rule.domains {
        let (field, v) = domain_matcher(d).map_err(bad)?;
        parts.push(field, v);
    }
    for ip in &rule.ips {
        let v = cidr(ip).map_err(bad)?;
        parts.push("ip_cidr", v);
    }
    for rs in &rule.rule_sets {
        let (tag, kind) = ctx.rule_set_tag(rs, name)?;
        if kind == RuleSetKind::Domain && !parts.domain_sets.contains(&tag) {
            parts.domain_sets.push(tag.clone());
        }
        parts.push("rule_set", tag);
    }
    for p in &rule.ports {
        match port(p).map_err(bad)? {
            PortSpec::One(n) => parts.ports.push(n),
            PortSpec::Range(r) => parts.port_ranges.push(r),
        }
    }
    if let Some(n) = rule.network.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        match n.to_ascii_lowercase().as_str() {
            "tcp" | "udp" => parts.network = Some(n.to_ascii_lowercase()),
            _ => return Err(bad(format!("сеть «{n}» — допустимо tcp или udp"))),
        }
    }
    Ok(parts)
}

/// Check the conditions of a rule without building a whole config
/// (used by the rule editor before saving).
pub fn validate_rule(rule: &Rule) -> Result<(), String> {
    if rule.name.trim().is_empty() {
        return Err("Дайте правилу название".into());
    }
    if rule.is_empty() {
        return Err("Добавьте хотя бы одно условие: программу, сайт, IP-адрес, порт или список".into());
    }
    for a in &rule.apps {
        app_regex(a)?;
    }
    for d in &rule.domains {
        domain_matcher(d)?;
    }
    for ip in &rule.ips {
        cidr(ip)?;
    }
    for p in &rule.ports {
        port(p)?;
    }
    for rs in &rule.rule_sets {
        rulesets::resolve(rs)?;
    }
    if let Some(n) = rule.network.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        if !matches!(n.to_ascii_lowercase().as_str(), "tcp" | "udp") {
            return Err(format!("сеть «{n}» — допустимо tcp или udp"));
        }
    }
    Ok(())
}

/// Text fragments that identify a user rule inside the rule descriptions
/// sing-box reports for each connection (`process_path_regex=… => route(x)`).
pub fn rule_signatures(rule: &Rule) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(a) = rule.apps.first() {
        // the escaped name or path appears inside the merged regex too
        match app_match(a, Os::CURRENT) {
            Ok(AppMatch::Name(n) | AppMatch::Package(n)) => out.push(n),
            Ok(AppMatch::Regex(r)) => {
                let body = r.trim_start_matches("(?i)^");
                out.push(body.strip_suffix('$').unwrap_or(body).to_string());
            }
            Err(_) => {}
        }
    }
    if let Some((_, v)) = rule.domains.first().and_then(|d| domain_matcher(d).ok()) {
        out.push(v);
    }
    if let Some(ip) = rule.ips.first().and_then(|i| cidr(i).ok()) {
        out.push(ip);
    }
    if let Some(rs) = rule.rule_sets.first().and_then(|r| rulesets::resolve(r).ok()) {
        out.push(rs.tag);
    }
    out
}

fn with_action(mut m: Map<String, Value>, target: &Target) -> Value {
    match target {
        Target::Outbound(tag) => {
            m.insert("action".into(), json!("route"));
            m.insert("outbound".into(), json!(tag));
        }
        Target::Reject => {
            m.insert("action".into(), json!("reject"));
        }
    }
    Value::Object(m)
}

fn route_rule(rule: &UserRule) -> Value {
    let UserRule { parts, match_all, target } = rule;
    let both = !parts.apps.is_empty() && parts.has_dest();
    if both && !match_all {
        let mut a = Map::new();
        parts.write_apps(&mut a);
        parts.write_filters(&mut a);
        let mut d = Map::new();
        parts.write_dest(&mut d);
        parts.write_filters(&mut d);
        let mut m = Map::new();
        m.insert("type".into(), json!("logical"));
        m.insert("mode".into(), json!("or"));
        m.insert("rules".into(), json!([Value::Object(a), Value::Object(d)]));
        return with_action(m, target);
    }
    let mut m = Map::new();
    parts.write_apps(&mut m);
    parts.write_dest(&mut m);
    parts.write_filters(&mut m);
    with_action(m, target)
}

/// DNS rule for the domain part of a user rule, if it makes sense: DNS
/// queries come from the Windows DNS service, so app conditions can't apply.
fn dns_rule(rule: &UserRule, remote: Option<&str>) -> Option<Value> {
    let UserRule { parts, match_all, target } = rule;
    if *match_all && !parts.apps.is_empty() {
        return None;
    }
    // a port-limited block must not kill name resolution for every port
    if *target == Target::Reject && parts.has_filters() {
        return None;
    }
    let mut m = Map::new();
    for field in ["domain", "domain_suffix", "domain_keyword", "domain_regex"] {
        if let Some(v) = parts.dest.get(field).filter(|v| !v.is_empty()) {
            m.insert(field.into(), json!(v));
        }
    }
    if !parts.domain_sets.is_empty() {
        m.insert("rule_set".into(), json!(parts.domain_sets));
    }
    if m.is_empty() {
        return None;
    }
    match target {
        Target::Reject => {
            m.insert("action".into(), json!("reject"));
        }
        Target::Outbound(tag) if tag == TAG_DIRECT => {
            m.insert("action".into(), json!("route"));
            m.insert("server".into(), json!(DNS_DIRECT));
        }
        Target::Outbound(_) => {
            m.insert("action".into(), json!("route"));
            m.insert("server".into(), json!(remote.unwrap_or(DNS_DIRECT)));
        }
    }
    Some(Value::Object(m))
}

/// The enabled rules, checked and split into sing-box matchers. The servers
/// they send to get their tags here: that is what makes a server "used".
fn checked_rules(ctx: &mut Ctx) -> Res<Vec<UserRule>> {
    let data = ctx.data;
    let mut out = Vec::new();
    for rule in data.rules.iter().filter(|r| r.enabled) {
        let label = format!("Правило «{}»", rule.name.trim());
        if rule.is_empty() {
            ctx.warnings.push(format!("{label} пустое и пропущено."));
            continue;
        }
        let target = ctx.target(&rule.route, &label)?;
        let parts = rule_parts(ctx, rule)?;
        out.push(UserRule { parts, match_all: rule.match_all, target });
    }
    Ok(out)
}

/// The server «DNS через VPN» goes through: the one for all other traffic;
/// else, when some rule sends to a server, the selected server, or without
/// one the first server a rule names.
fn dns_detour(ctx: &mut Ctx, final_target: &Target, user_rules: &[UserRule]) -> Option<String> {
    if let Some(tag) = final_target.server() {
        return Some(tag.to_string());
    }
    let first = user_rules.iter().find_map(|r| r.target.server())?;
    Some(match ctx.data.active_profile() {
        Some(p) => ctx.tag_for(p),
        None => first.to_string(),
    })
}

/// Route rules in the order sing-box checks them, and the tag of the outbound
/// for everything they did not match.
fn route_rules(
    ctx: &Ctx,
    mode: InboundMode,
    wiresock: Option<&WireSockLink>,
    user_rules: &[UserRule],
    final_target: &Target,
) -> (Vec<Value>, String) {
    let s = &ctx.data.settings;
    let mut rules: Vec<Value> = Vec::new();
    if s.sniff {
        rules.push(json!({"action": "sniff"}));
    }
    if wiresock.is_some() && mode == InboundMode::Tun {
        // WireSock's own packets go straight out. The helper is bound to the
        // network adapter and never reaches the tunnel; if it did, its traffic
        // would skip WireSock, so it is dropped rather than let out
        rules.push(json!({"process_name": ["wiresock-client.exe"], "action": "route", "outbound": TAG_DIRECT}));
        rules.push(json!({"process_name": [format!("{WIRESOCK_HELPER}.exe")], "action": "reject"}));
    }
    if mode == InboundMode::Tun {
        rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    }
    // A WireGuard server's own networks (AllowedIPs = 172.16.6.0/24) go to it,
    // before the local network rule keeps these private addresses home
    for p in &ctx.data.profiles {
        let Some(tag) = ctx.tag_of.get(&p.id) else { continue };
        let nets = wgconf::own_networks(&p.outbound);
        if !nets.is_empty() {
            rules.push(json!({"ip_cidr": nets, "action": "route", "outbound": tag}));
        }
    }
    if s.bypass_lan {
        rules.push(json!({"ip_is_private": true, "action": "route", "outbound": TAG_DIRECT}));
    }
    rules.extend(user_rules.iter().map(route_rule));
    let final_tag = match final_target {
        Target::Outbound(t) => t.clone(),
        Target::Reject => {
            rules.push(json!({"network": ["tcp", "udp"], "action": "reject"}));
            TAG_DIRECT.to_string()
        }
    };
    (rules, final_tag)
}

/// The `dns` block: the resolver for direct traffic, the one behind the
/// server (`remote_detour`), and which of them answers what.
fn dns_section(
    s: &Settings,
    mode: InboundMode,
    direct_dns_tls: bool,
    user_rules: &[UserRule],
    final_target: &Target,
    remote_detour: Option<&str>,
) -> Res<Value> {
    let dot = direct_dns_tls && mode == InboundMode::Tun && s.tun.strict_route;
    let direct = dns::server(&over_tls(&s.dns.direct, dot), DNS_DIRECT, None, DNS_BOOTSTRAP)
        .map_err(|e| BuildError(format!("DNS для прямого трафика: {e}")))?;
    let mut need_bootstrap = needs_bootstrap(&direct);
    let mut servers = vec![direct];
    let remote_tag = match remote_detour {
        Some(detour) => {
            let remote = dns::server(&s.dns.remote, DNS_REMOTE, Some(detour), DNS_BOOTSTRAP)
                .map_err(|e| BuildError(format!("DNS через VPN: {e}")))?;
            need_bootstrap |= needs_bootstrap(&remote);
            servers.push(remote);
            Some(DNS_REMOTE)
        }
        None => None,
    };
    if need_bootstrap {
        servers.push(bootstrap_dns(dot));
    }
    let rules: Vec<Value> = user_rules.iter().filter_map(|r| dns_rule(r, remote_tag)).collect();
    let dns_final = match (s.dns.policy, remote_tag) {
        (DnsPolicy::Direct, _) | (_, None) => DNS_DIRECT,
        (DnsPolicy::Remote, Some(r)) => r,
        (DnsPolicy::Auto, Some(r)) if final_target.server().is_some() => r,
        (DnsPolicy::Auto, Some(_)) => DNS_DIRECT,
    };
    let mut dns = Map::new();
    dns.insert("servers".into(), Value::Array(servers));
    if !rules.is_empty() {
        dns.insert("rules".into(), Value::Array(rules));
    }
    dns.insert("final".into(), json!(dns_final));
    dns.insert("strategy".into(), json!(dns_strategy(s)));
    Ok(Value::Object(dns))
}

/// Servers the way sing-box lists them: WireGuard and Tailscale are
/// `endpoints`, the rest are `outbounds`. `direct` always comes first.
struct Servers {
    outbounds: Vec<Value>,
    endpoints: Vec<Value>,
}

impl Servers {
    fn new(direct: Value) -> Servers {
        Servers { outbounds: vec![direct], endpoints: Vec::new() }
    }

    /// Add `p` under `tag`. `ob` is its stored settings, already fitted to the core.
    fn add(&mut self, p: &Profile, mut ob: Map<String, Value>, tag: &str) {
        wgconf::open_peer(&mut ob);
        ob.insert("tag".into(), json!(tag));
        if p.is_endpoint() {
            self.endpoints.push(Value::Object(ob));
        } else {
            self.outbounds.push(Value::Object(ob));
        }
    }
}

/// The servers some route uses.
struct Used {
    servers: Servers,
    /// Outbound tag → profile id.
    tags: HashMap<String, String>,
    /// The core they need.
    core: CoreKind,
}

fn check_tcp_header(p: &Profile, os: Os) -> Res<()> {
    if p.tcp_http_header() && os != Os::Android && !p.uses_xray_on(os) {
        return err(format!(
            "Для сервера «{}» с заголовком TCP HTTP нужен Xray-core на Windows или встроенное ядро ReTunl на Android.",
            p.name
        ));
    }
    Ok(())
}

fn used_servers(ctx: &mut Ctx, wiresock: Option<&WireSockLink>, extended_available: bool) -> Res<Used> {
    let data = ctx.data;
    let s = &data.settings;
    let mut direct = Map::new();
    direct.insert("type".into(), json!("direct"));
    direct.insert("tag".into(), json!(TAG_DIRECT));
    if let Some(iface) = s.direct_interface.as_deref().filter(|i| !i.trim().is_empty()) {
        direct.insert("bind_interface".into(), json!(iface.trim()));
    }
    let mut servers = Servers::new(Value::Object(direct));
    let mut tags = HashMap::new();
    let mut used: Vec<(&Profile, String)> = data
        .profiles
        .iter()
        .filter_map(|p| ctx.tag_of.get(&p.id).map(|t| (p, t.clone())))
        .collect();
    used.sort_by(|a, b| a.1.cmp(&b.1));
    let via_wiresock = |p: &Profile| wiresock.is_some_and(|w| w.profile_id == p.id);
    // WireSock runs its server itself: it asks nothing of the core
    let native = used.iter().map(|(p, _)| *p).filter(|p| !via_wiresock(p) && !p.uses_xray_on(ctx.os));
    let core = choose_core(s.core, native, extended_available)?;
    for (p, tag) in used {
        check_tcp_header(p, ctx.os)?;
        tags.insert(tag.clone(), p.id.clone());
        if let Some(w) = wiresock.filter(|_| via_wiresock(p)) {
            servers.outbounds.push(w.outbound(&tag));
            continue;
        }
        if p.uses_wiresock() && ctx.os != Os::Windows {
            ctx.warnings.push(format!("WireSock есть только в Windows: «{}» подключается обычным WireGuard.", p.name));
        } else if p.uses_wiresock() && wiresock.is_some() {
            ctx.warnings.push(format!(
                "Через WireSock работает один сервер за раз: «{}» подключается обычным WireGuard.",
                p.name
            ));
        }
        let mut ob = p
            .outbound
            .as_object()
            .cloned()
            .ok_or_else(|| BuildError(format!("Сервер «{}» повреждён: настройки не являются JSON-объектом", p.name)))?;
        if !ob.contains_key("type") {
            return err(format!("У сервера «{}» не указан тип протокола", p.name));
        }
        if core == CoreKind::Official && awg::strip_for_official(&mut ob) {
            ctx.warnings.push(format!(
                "У сервера «{}» не отправляются мусорные пакеты AmneziaWG (Jc/Jmin/Jmax): официальное ядро их не умеет. \
                 Скачайте ядро sing-box-lx в настройках, чтобы маскировка работала полностью.",
                p.name
            ));
        }
        servers.add(p, ob, &tag);
    }
    Ok(Used { servers, tags, core })
}

/// Where programs' traffic comes in: the virtual adapter or the local proxy.
fn inbound_section(s: &Settings, mode: InboundMode, os: Os, wiresock: Option<&WireSockLink>) -> Value {
    if mode == InboundMode::SystemProxy {
        return json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": s.mixed_port,
            "set_system_proxy": true,
        });
    }
    let mut address = vec![json!("172.19.0.1/30")];
    if s.ipv6 {
        address.push(json!("fdfe:dcba:9876::1/126"));
    }
    let stack = match s.tun.stack.as_str() {
        "system" | "gvisor" | "mixed" => s.tun.stack.clone(),
        _ => "mixed".into(),
    };
    let mut tun = json!({
        "type": "tun",
        "tag": "tun-in",
        "address": address,
        "mtu": s.tun.mtu.clamp(1280, 65535),
        "auto_route": true,
        "strict_route": s.tun.strict_route,
        "stack": stack,
    });
    if let Some(w) = wiresock.filter(|w| !w.keep_out.is_empty()) {
        tun["route_exclude_address"] = json!(w.keep_out);
    }
    // macOS names tunnels itself (utunN)
    if os == Os::Windows {
        let name = if s.tun.interface_name.trim().is_empty() { "ReTunl" } else { s.tun.interface_name.trim() };
        tun["interface_name"] = json!(name);
    }
    tun
}

/// Full config for the main connection.
pub fn build(data: &AppData, opts: &BuildOptions) -> Res<Built> {
    build_for(data, opts, Os::CURRENT)
}

/// [`build`] as it would be on `os`.
pub fn build_for(data: &AppData, opts: &BuildOptions, os: Os) -> Res<Built> {
    let s = &data.settings;
    // Android has no system proxy for other apps: only the VPN
    let mode = if os == Os::Android { InboundMode::Tun } else { s.mode };
    let wiresock = opts.wiresock.as_ref().filter(|_| os == Os::Windows);
    let mut ctx = Ctx::new(data, os);

    // the rules come first: they decide which servers are needed
    let final_target = ctx.target(&s.final_route, "Весь остальной трафик")?;
    let user_rules = checked_rules(&mut ctx)?;
    let remote_detour = dns_detour(&mut ctx, &final_target, &user_rules);

    let (rules, final_tag) = route_rules(&ctx, mode, wiresock, &user_rules, &final_target);
    let dns = dns_section(s, mode, opts.direct_dns_tls, &user_rules, &final_target, remote_detour.as_deref())?;
    let Used { servers, tags, core } = used_servers(&mut ctx, wiresock, opts.extended_available)?;
    let inbound = inbound_section(s, mode, os, wiresock);

    let rule_sets: Vec<RuleSetSource> = ctx.rule_sets.values().cloned().collect();
    let rule_set_json: Vec<Value> = rule_sets
        .iter()
        .map(|r| {
            json!({
                "type": "local",
                "tag": r.tag,
                "format": "binary",
                "path": opts.ruleset_dir.join(&r.file_name).to_string_lossy(),
            })
        })
        .collect();

    let mut route = Map::new();
    route.insert("rules".into(), Value::Array(rules));
    if !rule_set_json.is_empty() {
        route.insert("rule_set".into(), Value::Array(rule_set_json));
    }
    route.insert("final".into(), json!(final_tag));
    route.insert("auto_detect_interface".into(), json!(true));
    route.insert("find_process".into(), json!(true));
    route.insert("default_domain_resolver".into(), json!(DNS_DIRECT));

    let mut experimental = Map::new();
    experimental.insert(
        "clash_api".into(),
        json!({"external_controller": format!("127.0.0.1:{}", s.controller_port), "secret": opts.controller_secret}),
    );
    if let Some(cache) = &opts.cache_file {
        experimental.insert("cache_file".into(), json!({"enabled": true, "path": cache.to_string_lossy()}));
    }

    let mut config = Map::new();
    config.insert("log".into(), json!({"level": log_level(&s.log_level), "timestamp": true}));
    config.insert("dns".into(), dns);
    config.insert("inbounds".into(), json!([inbound]));
    config.insert("outbounds".into(), Value::Array(servers.outbounds));
    if !servers.endpoints.is_empty() {
        config.insert("endpoints".into(), Value::Array(servers.endpoints));
    }
    config.insert("route".into(), Value::Object(route));
    config.insert("experimental".into(), Value::Object(experimental));

    Ok(Built { config: Value::Object(config), core, tags, rule_sets, warnings: ctx.warnings })
}

/// Text of the error when a server needs sing-box-lx; the UI looks for the
/// [`NEED_EXTENDED`] marker to offer the download.
pub const NEED_EXTENDED: &str = "ядро sing-box-lx";

/// Core for a set of servers, with a clear error when sing-box-lx is needed.
pub fn choose_core<'a>(
    pref: CorePref,
    profiles: impl Iterator<Item = &'a Profile>,
    extended_available: bool,
) -> Res<CoreKind> {
    let mut need = CoreNeed::Any;
    let mut strict: Vec<&Profile> = Vec::new();
    for p in profiles {
        let n = p.core_need();
        if n == CoreNeed::Extended {
            strict.push(p);
        }
        need = need.max(n);
    }
    awg::pick_core(pref, need, extended_available).ok_or_else(|| {
        let names: Vec<String> = strict
            .iter()
            .take(3)
            .map(|p| format!("«{}» ({})", p.name, awg::need_reason(&p.outbound)))
            .collect();
        let who = match names.len() {
            0 => "В настройках выбрано".to_string(),
            1 => format!("Сервер {} работает только через", names[0]),
            _ => format!("Серверы {} работают только через", names.join(", ")),
        };
        BuildError(match (pref, extended_available) {
            (CorePref::Official, _) => format!(
                "{who} {NEED_EXTENDED}, а в настройках выбрано официальное ядро. Переключите ядро в «Настройки» → «Ядро и списки»."
            ),
            _ => format!("{who} {NEED_EXTENDED}. Скачайте его в «Настройки» → «Ядро и списки»."),
        })
    })
}

fn log_level(l: &str) -> &'static str {
    match l {
        "trace" => "trace",
        "debug" => "debug",
        "warn" => "warn",
        "error" => "error",
        _ => "info",
    }
}

/// Probe config: every given server as an outbound tagged with its id, no
/// inbounds, control API on `port`. Used for real latency tests via
/// `GET /proxies/{id}/delay` without touching system networking.
pub fn build_probe(profiles: &[&Profile], settings: &Settings, port: u16, secret: &str, core: CoreKind) -> Res<Value> {
    let direct = dns::server(&settings.dns.direct, DNS_DIRECT, None, DNS_BOOTSTRAP)
        .map_err(|e| BuildError(format!("DNS: {e}")))?;
    let mut dns_servers = vec![direct.clone()];
    if needs_bootstrap(&direct) {
        dns_servers.push(bootstrap_dns(false));
    }
    let mut servers = Servers::new(json!({"type": "direct", "tag": TAG_DIRECT}));
    for p in profiles {
        check_tcp_header(p, Os::CURRENT)?;
        let Some(mut ob) = p.outbound.as_object().cloned() else { continue };
        if core == CoreKind::Official {
            awg::strip_for_official(&mut ob);
        }
        servers.add(p, ob, &p.id);
    }
    let mut config = json!({
        "log": {"level": "warn", "timestamp": true},
        "dns": {"servers": dns_servers, "final": DNS_DIRECT, "strategy": dns_strategy(settings)},
        "outbounds": servers.outbounds,
        "route": {"final": TAG_DIRECT, "auto_detect_interface": true, "default_domain_resolver": DNS_DIRECT},
        "experimental": {"clash_api": {"external_controller": format!("127.0.0.1:{port}"), "secret": secret}},
    });
    if !servers.endpoints.is_empty() {
        config["endpoints"] = Value::Array(servers.endpoints);
    }
    Ok(config)
}

#[cfg(test)]
mod tests;
