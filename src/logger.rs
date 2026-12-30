use std::io::{self, Write};
use std::sync::{Arc, Mutex};

/// ログ出力レベル（値が大きいほど重要度が高い）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
    Silent = 4,
}

impl Level {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim().to_ascii_lowercase();
        match text.as_str() {
            "" | "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            "silent" => Ok(Self::Silent),
            _ => Err(format!(
                "不明なログレベルです: {:?} (debug / info / warn / error / silent のいずれかを指定してください)",
                raw
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// ログ注入を防ぐため、タブ以外の制御文字（\r, \n, < 0x20, 0x7f）を '?' に置換する。
pub fn sanitize_log_line(s: &str) -> String {
    if s.bytes().all(|b| (b >= 0x20 || b == b'\t') && b != 0x7f) {
        return s.to_owned();
    }
    let bytes: Vec<u8> = s
        .bytes()
        .map(|b| {
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                b'?'
            } else {
                b
            }
        })
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

type SharedWriter = Arc<Mutex<Box<dyn Write + Send>>>;

#[derive(Clone)]
pub struct Logger {
    level: Level,
    out: SharedWriter,
    err_out: SharedWriter,
}

impl Logger {
    pub fn new(level: Level, out: Box<dyn Write + Send>, err_out: Box<dyn Write + Send>) -> Self {
        Self {
            level,
            out: Arc::new(Mutex::new(out)),
            err_out: Arc::new(Mutex::new(err_out)),
        }
    }

    pub fn new_std(level: Level) -> Self {
        Self::new(level, Box::new(io::stdout()), Box::new(io::stderr()))
    }

    pub fn discard() -> Self {
        Self::new(Level::Silent, Box::new(io::sink()), Box::new(io::sink()))
    }

    pub fn level(&self) -> Level {
        self.level
    }

    fn write_line(&self, level: Level, target: &SharedWriter, msg: &str) {
        if level < self.level {
            return;
        }
        let sanitized = sanitize_log_line(msg);
        if let Ok(mut w) = target.lock() {
            let _ = w.write_all(sanitized.as_bytes());
            let _ = w.write_all(b"\n");
        }
    }

    pub fn debug(&self, msg: impl AsRef<str>) {
        self.write_line(Level::Debug, &self.out, msg.as_ref());
    }

    pub fn info(&self, msg: impl AsRef<str>) {
        self.write_line(Level::Info, &self.out, msg.as_ref());
    }

    pub fn warn(&self, msg: impl AsRef<str>) {
        self.write_line(Level::Warn, &self.err_out, msg.as_ref());
    }

    pub fn error(&self, msg: impl AsRef<str>) {
        self.write_line(Level::Error, &self.err_out, msg.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_level_and_sanitize() {
        assert_eq!(Level::parse("").unwrap(), Level::Info);
        assert_eq!(Level::parse("DEBUG").unwrap(), Level::Debug);
        assert!(Level::parse("invalid").is_err());
        assert_eq!(sanitize_log_line("a\r\nb\tc\x7f"), "a??b\tc?");
    }
}
