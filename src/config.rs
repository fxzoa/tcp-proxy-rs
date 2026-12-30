use std::env;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

use crate::guard::IpFilter;
use crate::logger::Level;

const DEFAULT_HOST: &str = "0.0.0.0";
const DEFAULT_PORT: u64 = 8080;
const MAX_PORT: u64 = 65535;
const DEFAULT_OUTBOUND_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_IDLE_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_SHUTDOWN_TIMEOUT_MS: u64 = 25_000;
const DEFAULT_MAX_CONNECTIONS: u64 = 2048;
const MAX_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000 * 365;

/// 固定宛先フォワードの 1 ルール。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRule {
    pub listen: String,
    pub target_host: String,
    pub target_port: u16,
}

/// TLS SNI パススルー設定。
#[derive(Debug, Clone)]
pub struct SniConfig {
    pub listen: String,
    pub routes: Vec<(String, String)>,
    pub default_target: Option<String>,
}

/// アプリケーション全体の設定。
#[derive(Debug, Clone)]
pub struct Config {
    pub rules: Vec<ForwardRule>,
    pub sni: Option<SniConfig>,
    pub outbound_timeout: Duration,
    pub idle_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub max_connections: usize,
    pub allow_private_destinations: bool,
    pub client_filter: IpFilter,
    pub health_port: Option<u16>,
    pub log_level: Level,
}

impl Config {
    pub fn load<F>(getenv: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut errs: Vec<String> = Vec::new();
        let get = |name: &str| getenv(name).unwrap_or_default();
        let str_or = |name: &str, def: &str| -> String {
            let v = get(name);
            let t = v.trim();
            if t.is_empty() {
                def.to_owned()
            } else {
                t.to_owned()
            }
        };

        let host = str_or("HOST", DEFAULT_HOST);
        let port = collect(&mut errs, parse_u64("PORT", &get("PORT"), DEFAULT_PORT, 1, MAX_PORT), DEFAULT_PORT) as u16;
        let default_listen = format_host_port(&host, port);

        let outbound_ms = collect(
            &mut errs,
            parse_u64("OUTBOUND_TIMEOUT_MS", &get("OUTBOUND_TIMEOUT_MS"), DEFAULT_OUTBOUND_TIMEOUT_MS, 0, MAX_TIMEOUT_MS),
            DEFAULT_OUTBOUND_TIMEOUT_MS,
        );
        let idle_ms = collect(
            &mut errs,
            parse_u64("IDLE_TIMEOUT_MS", &get("IDLE_TIMEOUT_MS"), DEFAULT_IDLE_TIMEOUT_MS, 0, MAX_TIMEOUT_MS),
            DEFAULT_IDLE_TIMEOUT_MS,
        );
        let shutdown_ms = collect(
            &mut errs,
            parse_u64("SHUTDOWN_TIMEOUT_MS", &get("SHUTDOWN_TIMEOUT_MS"), DEFAULT_SHUTDOWN_TIMEOUT_MS, 1, MAX_TIMEOUT_MS),
            DEFAULT_SHUTDOWN_TIMEOUT_MS,
        );
        let max_connections = collect(
            &mut errs,
            parse_u64("MAX_CONNECTIONS", &get("MAX_CONNECTIONS"), DEFAULT_MAX_CONNECTIONS, 0, 1 << 24),
            DEFAULT_MAX_CONNECTIONS,
        ) as usize;
        let allow_private_destinations = collect(
            &mut errs,
            parse_bool("ALLOW_PRIVATE_DESTINATIONS", &get("ALLOW_PRIVATE_DESTINATIONS"), false),
            false,
        );
        let client_filter = collect(
            &mut errs,
            IpFilter::parse_list(&get("ALLOWED_CLIENT_IPS")).map_err(|e| format!("ALLOWED_CLIENT_IPS が不正です: {e}")),
            IpFilter::default(),
        );
        let health_port_raw = collect(
            &mut errs,
            parse_u64("HEALTH_PORT", &get("HEALTH_PORT"), 0, 0, MAX_PORT),
            0,
        );
        let health_port = if health_port_raw == 0 {
            None
        } else {
            Some(health_port_raw as u16)
        };
        let log_level = collect(
            &mut errs,
            Level::parse(&get("LOG_LEVEL")).map_err(|e| format!("LOG_LEVEL が不正です: {e}")),
            Level::Info,
        );

        let rules = parse_forward_section(&get, &default_listen, &mut errs);
        let sni = parse_sni_section(&get, &default_listen, &mut errs);

        if rules.is_empty() && sni.is_none() {
            errs.push(
                "転送設定がありません。TARGET_HOST/TARGET_PORT、RULES、または SNI_ROUTES/SNI_DEFAULT_TARGET のいずれかを指定してください"
                    .to_owned(),
            );
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }

        Ok(Self {
            rules,
            sni,
            outbound_timeout: Duration::from_millis(outbound_ms),
            idle_timeout: Duration::from_millis(idle_ms),
            shutdown_timeout: Duration::from_millis(shutdown_ms),
            max_connections,
            allow_private_destinations,
            client_filter,
            health_port,
            log_level,
        })
    }
}

/// `host:port`（IPv6 `[::1]:443` 対応）を分解・検証する。
pub fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let text = addr.trim();
    if text.is_empty() {
        return Err("空のアドレスです".to_owned());
    }
    let (host, port_str) = if let Some(rest) = text.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("IPv6 角括弧が閉じていません: {text:?}"))?;
        let p = after
            .strip_prefix(':')
            .ok_or_else(|| format!("ポート番号がありません: {text:?}"))?;
        (h, p)
    } else {
        text.rsplit_once(':')
            .ok_or_else(|| format!("host:port 形式ではありません: {text:?}"))?
    };
    if host.is_empty() || host.contains(':') && !text.starts_with('[') {
        return Err(format!("ホスト名が不正です: {text:?}"));
    }
    let port = parse_u64("PORT", port_str, 0, 1, MAX_PORT)? as u16;
    Ok((host.to_owned(), port))
}

fn parse_forward_section<F>(get: &F, default_listen: &str, errs: &mut Vec<String>) -> Vec<ForwardRule>
where
    F: Fn(&str) -> String,
{
    let mut rules = Vec::new();
    let rules_raw = get("RULES");
    if !rules_raw.trim().is_empty() {
        match parse_forward_rules(&rules_raw) {
            Ok(parsed) => rules.extend(parsed),
            Err(e) => errs.push(format!("RULES が不正です: {e}")),
        }
    }

    let target_host = get("TARGET_HOST").trim().to_owned();
    let target_port_raw = get("TARGET_PORT").trim().to_owned();
    if !target_host.is_empty() || !target_port_raw.is_empty() {
        if target_host.is_empty() {
            errs.push("TARGET_PORT が指定されていますが TARGET_HOST が未設定です".to_owned());
        } else {
            let target_port = collect(
                errs,
                parse_u64("TARGET_PORT", &target_port_raw, 0, 1, MAX_PORT),
                0,
            ) as u16;
            if target_port > 0 {
                rules.push(ForwardRule {
                    listen: default_listen.to_owned(),
                    target_host,
                    target_port,
                });
            }
        }
    }
    rules
}

fn parse_sni_section<F>(get: &F, default_listen: &str, errs: &mut Vec<String>) -> Option<SniConfig>
where
    F: Fn(&str) -> String,
{
    let sni_routes_raw = get("SNI_ROUTES");
    let sni_default_raw = get("SNI_DEFAULT_TARGET").trim().to_owned();
    if sni_routes_raw.trim().is_empty() && sni_default_raw.is_empty() {
        return None;
    }
    let routes = if sni_routes_raw.trim().is_empty() {
        Vec::new()
    } else {
        match parse_sni_routes(&sni_routes_raw) {
            Ok(r) => r,
            Err(e) => {
                errs.push(format!("SNI_ROUTES が不正です: {e}"));
                Vec::new()
            }
        }
    };
    let default_target = if sni_default_raw.is_empty() {
        None
    } else {
        match split_host_port(&sni_default_raw) {
            Ok(_) => Some(sni_default_raw),
            Err(e) => {
                errs.push(format!("SNI_DEFAULT_TARGET が不正です: {e}"));
                None
            }
        }
    };
    Some(SniConfig {
        listen: default_listen.to_owned(),
        routes,
        default_target,
    })
}

fn parse_kv_entries(raw: &str, expected_fmt: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for entry in raw.split([',', ';']) {
        let item = entry.trim();
        if item.is_empty() {
            continue;
        }
        let (key, val) = item
            .split_once('=')
            .ok_or_else(|| format!("{item:?} は {expected_fmt} 形式ではありません"))?;
        out.push((key.trim().to_owned(), val.trim().to_owned()));
    }
    Ok(out)
}

fn parse_forward_rules(raw: &str) -> Result<Vec<ForwardRule>, String> {
    let mut out = Vec::new();
    for (listen, target) in parse_kv_entries(raw, "listen=target")? {
        split_host_port(&listen)?;
        let (target_host, target_port) = split_host_port(&target)?;
        out.push(ForwardRule {
            listen,
            target_host,
            target_port,
        });
    }
    Ok(out)
}

fn parse_sni_routes(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (pattern, target) in parse_kv_entries(raw, "hostname=target_host:port")? {
        let pattern = pattern.to_ascii_lowercase();
        if pattern.is_empty() {
            return Err(format!("ホスト名が空です (target={target:?})"));
        }
        split_host_port(&target)?;
        out.push((pattern, target));
    }
    Ok(out)
}

pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn collect<T>(errs: &mut Vec<String>, res: Result<T, String>, fallback: T) -> T {
    match res {
        Ok(v) => v,
        Err(e) => {
            errs.push(e);
            fallback
        }
    }
}

fn parse_u64(name: &str, raw: &str, def: u64, min: u64, max: u64) -> Result<u64, String> {
    let text = raw.trim();
    if text.is_empty() {
        return if def > 0 || min == 0 {
            Ok(def)
        } else {
            Err(format!("{name} が未設定です ({min} 以上 {max} 以下の整数を指定してください)"))
        };
    }
    if text.starts_with('+') || text.starts_with('-') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} が不正です: {text:?} ({min} 以上 {max} 以下の整数を指定してください)"));
    }
    let v = text
        .parse::<u64>()
        .map_err(|_| format!("{name} が不正です: {text:?} ({min} 以上 {max} 以下の整数を指定してください)"))?;
    if v < min || v > max {
        return Err(format!("{name} が不正です: {text:?} ({min} 以上 {max} 以下の整数を指定してください)"));
    }
    Ok(v)
}

fn parse_bool(name: &str, raw: &str, def: bool) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(def),
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{name} が不正です: {:?} (true または false を指定してください)", raw.trim())),
    }
}

pub fn load_dotenv(path: impl AsRef<Path>) -> Result<(), String> {
    let path = path.as_ref();
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {}", path.display(), e)),
    };
    let pairs = parse_dotenv(&content).map_err(|e| format!("{}: {}", path.display(), e))?;
    for (k, v) in pairs {
        if env::var_os(&k).is_none() {
            env::set_var(k, v);
        }
    }
    Ok(())
}

pub fn parse_dotenv(content: &str) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("{line_no} 行目の形式が不正です"));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("{line_no} 行目の形式が不正です"));
        }
        pairs.push((key.to_owned(), unquote(value.trim())));
    }
    Ok(pairs)
}

fn unquote(v: &str) -> String {
    let bytes = v.as_bytes();
    if bytes.len() >= 2 && (bytes[0] == b'"' || bytes[0] == b'\'') {
        if let Some(end) = v[1..].find(bytes[0] as char) {
            return v[1..1 + end].to_owned();
        }
    }
    if let Some(idx) = v.find(" #") {
        return v[..idx].trim().to_owned();
    }
    v.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load_map(entries: &[(&str, &str)]) -> Result<Config, String> {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::load(|k| map.get(k).cloned())
    }

    #[test]
    fn rejects_empty_routes() {
        assert!(load_map(&[]).is_err());
    }

    #[test]
    fn loads_single_forward_and_multi_rules() {
        let cfg = load_map(&[
            ("PORT", "9000"),
            ("TARGET_HOST", "example.com"),
            ("TARGET_PORT", "443"),
            ("RULES", "127.0.0.1:9001=1.1.1.1:80, [::1]:9002=[::1]:443"),
        ])
        .unwrap();
        assert_eq!(cfg.rules.len(), 3);
        assert_eq!(cfg.rules[0].listen, "127.0.0.1:9001");
        assert_eq!(cfg.rules[2].listen, "0.0.0.0:9000");
        assert_eq!(cfg.rules[2].target_host, "example.com");
        assert_eq!(cfg.rules[2].target_port, 443);
    }

    #[test]
    fn loads_sni_routes() {
        let cfg = load_map(&[
            ("HOST", "127.0.0.1"),
            ("PORT", "8443"),
            ("SNI_ROUTES", "a.example.com=10.0.0.1:443,*.b.example.com=10.0.0.2:443"),
            ("SNI_DEFAULT_TARGET", "10.0.0.3:443"),
        ])
        .unwrap();
        let sni = cfg.sni.unwrap();
        assert_eq!(sni.listen, "127.0.0.1:8443");
        assert_eq!(sni.routes.len(), 2);
        assert_eq!(sni.default_target.as_deref(), Some("10.0.0.3:443"));
    }
}
