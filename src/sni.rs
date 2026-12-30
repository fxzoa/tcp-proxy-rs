/// TLS ClientHello から SNI (server_name) を抽出した結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniResult {
    /// SNI ホスト名を抽出できた。
    ServerName(String),
    /// まだデータが不足しており追加読み込みが必要。
    NeedMore,
    /// TLS ClientHello ではない、または SNI 拡張が含まれない。
    NotTls,
}

/// TLS レコード先頭バイト列から ClientHello の SNI 拡張 (type=0x0000, name_type=0x00) を解析する。
pub fn parse_client_hello_sni(data: &[u8]) -> SniResult {
    let body = match extract_handshake_record(data) {
        Ok(b) => b,
        Err(res) => return res,
    };
    let Some(extensions) = extract_client_hello_extensions(body) else {
        return SniResult::NotTls;
    };
    find_server_name_in_extensions(extensions)
}

fn extract_handshake_record(data: &[u8]) -> Result<&[u8], SniResult> {
    // TLS record header: 5 bytes [content_type(1), major(1), minor(1), length(2)]
    if data.is_empty() {
        return Err(SniResult::NeedMore);
    }
    // Handshake record type = 0x16
    if data[0] != 0x16 {
        return Err(SniResult::NotTls);
    }
    if data.len() < 5 {
        return Err(SniResult::NeedMore);
    }
    // TLS 1.x record major version = 0x03
    if data[1] != 0x03 {
        return Err(SniResult::NotTls);
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len == 0 || record_len > 16 * 1024 + 2048 {
        return Err(SniResult::NotTls);
    }
    let total_needed = 5 + record_len;
    if data.len() < total_needed {
        return Err(SniResult::NeedMore);
    }
    Ok(&data[5..total_needed])
}

fn extract_client_hello_extensions(body: &[u8]) -> Option<&[u8]> {
    // Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
    if body.len() < 4 || body[0] != 0x01 {
        return None;
    }
    let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | (body[3] as usize);
    let end = 4 + hs_len;
    if body.len() < end {
        return None;
    }
    let mut pos = 4;

    // client_version (2) + random (32)
    pos += 34;
    if pos >= end {
        return None;
    }
    // session_id (1-byte length + bytes)
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    // cipher_suites (2-byte length + bytes)
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > end {
        return None;
    }
    // compression_methods (1-byte length + bytes)
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    // extensions (2-byte length + list)
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total;
    if ext_end > end {
        return None;
    }
    Some(&body[pos..ext_end])
}

fn find_server_name_in_extensions(extensions: &[u8]) -> SniResult {
    let mut pos = 0;
    while pos + 4 <= extensions.len() {
        let ext_type = u16::from_be_bytes([extensions[pos], extensions[pos + 1]]);
        let ext_len = u16::from_be_bytes([extensions[pos + 2], extensions[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > extensions.len() {
            return SniResult::NotTls;
        }
        if ext_type == 0x0000 {
            return parse_server_name_ext(&extensions[pos..pos + ext_len]);
        }
        pos += ext_len;
    }
    SniResult::NotTls
}

fn parse_server_name_ext(ext: &[u8]) -> SniResult {
    if ext.len() < 2 {
        return SniResult::NotTls;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if 2 + list_len > ext.len() {
        return SniResult::NotTls;
    }
    let mut pos = 2;
    let list_end = 2 + list_len;
    while pos + 3 <= list_end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > list_end {
            return SniResult::NotTls;
        }
        if name_type == 0x00 {
            if let Ok(name) = std::str::from_utf8(&ext[pos..pos + name_len]) {
                let lower = name.trim().to_ascii_lowercase();
                if !lower.is_empty() {
                    return SniResult::ServerName(lower);
                }
            }
            return SniResult::NotTls;
        }
        pos += name_len;
    }
    SniResult::NotTls
}

/// SNI ルーティングテーブル（完全一致および `*.example.com` ワイルドカード対応）。
#[derive(Debug, Clone)]
pub struct SniRouter {
    rules: Vec<(String, String)>,
    default_target: Option<String>,
}

impl SniRouter {
    pub fn new(rules: Vec<(String, String)>, default_target: Option<String>) -> Self {
        let normalized = rules
            .into_iter()
            .map(|(pat, target)| (pat.trim().to_ascii_lowercase(), target))
            .collect();
        Self {
            rules: normalized,
            default_target,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.default_target.is_none()
    }

    pub fn resolve(&self, server_name: Option<&str>) -> Option<&str> {
        if let Some(name) = server_name {
            let lower = name.trim().to_ascii_lowercase();
            // 1. 完全一致を優先
            for (pat, target) in &self.rules {
                if !pat.starts_with("*.") && *pat == lower {
                    return Some(target.as_str());
                }
            }
            // 2. ワイルドカード一致 (*.example.com)
            for (pat, target) in &self.rules {
                if let Some(suffix) = pat.strip_prefix("*.") {
                    if lower.len() > suffix.len() + 1 && lower.ends_with(&format!(".{suffix}")) {
                        return Some(target.as_str());
                    }
                }
            }
        }
        self.default_target.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00); // host_name
        sni_ext_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hello.extend_from_slice(&[0x42; 32]); // random
        hello.push(0); // session_id len
        hello.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1); // compression methods len
        hello.push(0); // null compression
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hl = hello.len();
        hs.push(((hl >> 16) & 0xff) as u8);
        hs.push(((hl >> 8) & 0xff) as u8);
        hs.push((hl & 0xff) as u8);
        hs.extend_from_slice(&hello);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_sni_and_handles_incomplete_or_non_tls() {
        let hello = build_client_hello("API.Example.COM");
        assert_eq!(
            parse_client_hello_sni(&hello),
            SniResult::ServerName("api.example.com".to_owned())
        );
        assert_eq!(parse_client_hello_sni(&hello[..10]), SniResult::NeedMore);
        assert_eq!(parse_client_hello_sni(b"GET / HTTP/1.1\r\n"), SniResult::NotTls);
    }

    #[test]
    fn router_prefers_exact_then_wildcard_then_default() {
        let router = SniRouter::new(
            vec![
                ("*.example.com".to_owned(), "wild:443".to_owned()),
                ("api.example.com".to_owned(), "exact:443".to_owned()),
            ],
            Some("fallback:443".to_owned()),
        );
        assert_eq!(router.resolve(Some("api.example.com")), Some("exact:443"));
        assert_eq!(router.resolve(Some("www.example.com")), Some("wild:443"));
        assert_eq!(router.resolve(Some("other.test")), Some("fallback:443"));
        assert_eq!(router.resolve(None), Some("fallback:443"));
    }
}
