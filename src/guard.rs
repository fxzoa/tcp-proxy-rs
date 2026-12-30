use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

#[derive(Debug)]
pub enum GuardError {
    ForbiddenDestination,
    Timeout(String),
    EmptyResolution(String),
    Connect(io::Error),
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenDestination => f.write_str("destination not allowed"),
            Self::Timeout(msg) => f.write_str(msg),
            Self::EmptyResolution(host) => write!(f, "宛先の名前解決結果が空です: {}", host),
            Self::Connect(err) => write!(f, "{}", err),
        }
    }
}

impl std::error::Error for GuardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(err) => Some(err),
            _ => None,
        }
    }
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 224
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return true;
    }
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true;
    }
    if s[0] == 0x2001 && s[1] == 0 {
        return true;
    }
    if s[0] == 0x2002 {
        return true;
    }
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xff00) == 0xff00 {
        return true;
    }
    false
}

/// 宛先検証付きの名前解決・TCP 接続を行う（SSRF / DNS リバインディング対策）。
#[derive(Debug, Clone)]
pub struct Guard {
    allow_private: bool,
    dial_timeout: Duration,
}

impl Guard {
    pub fn new(allow_private: bool, dial_timeout: Duration) -> Self {
        Self {
            allow_private,
            dial_timeout,
        }
    }

    pub async fn resolve_allowed(&self, host: &str) -> Result<Vec<IpAddr>, GuardError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        let addrs: Vec<IpAddr> = if let Ok(ip) = trimmed.parse::<IpAddr>() {
            vec![ip]
        } else {
            let lookup = lookup_host((trimmed, 0));
            let resolved = if !self.dial_timeout.is_zero() {
                timeout(self.dial_timeout, lookup)
                    .await
                    .map_err(|_| GuardError::Timeout("DNS lookup timeout".to_owned()))?
                    .map_err(GuardError::Connect)?
            } else {
                lookup.await.map_err(GuardError::Connect)?
            };
            resolved.map(|sa| sa.ip()).collect()
        };

        if addrs.is_empty() {
            return Err(GuardError::EmptyResolution(trimmed.to_owned()));
        }
        if !self.allow_private && addrs.iter().any(|ip| is_forbidden_ip(*ip)) {
            return Err(GuardError::ForbiddenDestination);
        }
        Ok(addrs)
    }

    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, GuardError> {
        let addrs = self.resolve_allowed(host).await?;
        let mut last_err: Option<GuardError> = None;

        for ip in addrs {
            if !self.allow_private && is_forbidden_ip(ip) {
                return Err(GuardError::ForbiddenDestination);
            }
            let addr = SocketAddr::new(ip, port);
            let fut = TcpStream::connect(addr);
            let result = if !self.dial_timeout.is_zero() {
                match timeout(self.dial_timeout, fut).await {
                    Ok(res) => res.map_err(GuardError::Connect),
                    Err(_) => Err(GuardError::Timeout("connect timeout".to_owned())),
                }
            } else {
                fut.await.map_err(GuardError::Connect)
            };
            match result {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(GuardError::EmptyResolution(host.to_owned())))
    }
}

/// 送信元 IP / CIDR 許可リスト。空の場合は全許可。
#[derive(Debug, Clone, Default)]
pub struct IpFilter {
    cidrs: Vec<(IpAddr, u8)>,
}

impl IpFilter {
    pub fn parse_list(raw: &str) -> Result<Self, String> {
        let mut cidrs = Vec::new();
        for entry in raw.split(',') {
            let text = entry.trim();
            if text.is_empty() {
                continue;
            }
            cidrs.push(parse_cidr(text)?);
        }
        Ok(Self { cidrs })
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        if self.cidrs.is_empty() {
            return true;
        }
        let normalized = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        self.cidrs.iter().any(|(net, prefix)| ip_in_cidr(normalized, *net, *prefix))
    }
}

fn parse_cidr(text: &str) -> Result<(IpAddr, u8), String> {
    if let Some((ip_str, prefix_str)) = text.split_once('/') {
        let ip: IpAddr = ip_str
            .trim()
            .parse()
            .map_err(|_| format!("不正な IP/CIDR です: {text:?}"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| format!("不正なプレフィックス長です: {text:?}"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_bits {
            return Err(format!("プレフィックス長が範囲外です: {text:?}"));
        }
        Ok((ip, prefix))
    } else {
        let ip: IpAddr = text
            .parse()
            .map_err(|_| format!("不正な IP アドレスです: {text:?}"))?;
        let bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok((ip, bits))
    }
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_ips_detected() {
        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn ip_filter_exact_and_cidr() {
        let filter = IpFilter::parse_list("127.0.0.1, 10.0.0.0/8, fd00::/8").unwrap();
        assert!(filter.allow("127.0.0.1".parse().unwrap()));
        assert!(filter.allow("10.20.30.40".parse().unwrap()));
        assert!(filter.allow("fd12::1".parse().unwrap()));
        assert!(filter.allow("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!filter.allow("192.168.1.1".parse().unwrap()));
        assert!(!filter.allow("8.8.8.8".parse().unwrap()));
        assert!(IpFilter::parse_list("10.0.0.1/33").is_err());
    }
}
