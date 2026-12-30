//! Banner grabbing, service fingerprinting and risk notes.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_BANNER: usize = 256;
const READ_TIMEOUT: Duration = Duration::from_millis(600);

/// Ports that expect the client to talk first (HTTP-like).
const HTTP_PORTS: &[u16] = &[80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 3000, 5000, 9000];

pub fn needs_http_probe(port: u16) -> bool {
    HTTP_PORTS.contains(&port)
}

/// Grab the first bytes the service sends after connect (optionally after an
/// HTTP probe). Returns `None` when the service stays silent.
const HTTP_PROBE: &[u8] =
    b"HEAD / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: port-sentinel/0.1\r\nConnection: close\r\n\r\n";

pub async fn grab(stream: &mut TcpStream, http_probe: bool) -> Option<String> {
    if http_probe {
        let _ = stream.write_all(HTTP_PROBE).await;
    }

    if let Some(banner) = read_once(stream).await {
        return Some(banner);
    }

    // Silent service on a non-HTTP port: try one HTTP probe as a fallback.
    if !http_probe {
        let _ = stream.write_all(HTTP_PROBE).await;
        return read_once(stream).await;
    }
    None
}

async fn read_once(stream: &mut TcpStream) -> Option<String> {
    let mut buf = [0u8; MAX_BANNER];
    let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    Some(sanitize(&buf[..n]))
}

/// Convert raw bytes into a single clean printable line.
fn sanitize(raw: &[u8]) -> String {
    let mut out = String::new();
    for &b in raw {
        match b {
            b'\n' | b'\r' | b'\t' => out.push_str(" | "),
            0x20..=0x7e => out.push(b as char),
            _ => out.push('.'),
        }
        if out.len() > 160 {
            break;
        }
    }
    // collapse the separators we introduced
    let cleaned: Vec<&str> = out.split('|').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    cleaned.join(" | ")
}

/// Guess the service name from the banner, falling back to a port table.
pub fn classify(port: u16, banner: Option<&str>) -> String {
    if let Some(b) = banner {
        let up = b.to_ascii_uppercase();
        if up.contains("SSH-") {
            return "ssh".into();
        }
        if up.contains("HTTP/") {
            return if port == 443 || port == 8443 { "https".into() } else { "http".into() };
        }
        if up.starts_with("220") && up.contains("FTP") {
            return "ftp".into();
        }
        if up.starts_with("220") && (up.contains("SMTP") || up.contains("ESMTP") || up.contains("POSTFIX")) {
            return "smtp".into();
        }
        if up.contains("REDIS") {
            return "redis".into();
        }
        if up.contains("MYSQL") {
            return "mysql".into();
        }
        if up.contains("RDP") {
            return "rdp".into();
        }
        if up.contains("SMTP") {
            return "smtp".into();
        }
        if up.contains("IMAP") {
            return "imap".into();
        }
        if up.contains("POP3") {
            return "pop3".into();
        }
    }
    known_port(port).to_string()
}

/// Well-known port → service name table.
pub fn known_port(port: u16) -> &'static str {
    match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 => "imap",
        161 => "snmp",
        389 | 636 => "ldap",
        443 => "https",
        445 => "smb",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        2049 => "nfs",
        2181 => "zookeeper",
        2375 | 2376 => "docker",
        3000 => "http-alt",
        3306 => "mysql",
        3389 => "rdp",
        4369 => "epmd",
        5000 => "http-alt",
        5432 => "postgresql",
        5601 => "kibana",
        5672 => "amqp",
        5900 => "vnc",
        5984 => "couchdb",
        5985 | 5986 => "winrm",
        6379 => "redis",
        6443 => "kubernetes-api",
        7001 => "weblogic",
        8000 => "http-alt",
        8008 => "http-alt",
        8080 => "http-alt",
        8081 => "http-alt",
        8088 => "http-alt",
        8443 => "https-alt",
        8888 => "http-alt",
        9000 => "http-alt",
        9090 => "http-alt",
        9200 => "elasticsearch",
        9300 => "elasticsearch",
        10000 => "webmin",
        11211 => "memcached",
        15672 => "rabbitmq-mgmt",
        27017 => "mongodb",
        50000 => "db2",
        _ => "unknown",
    }
}

/// Short risk note for ports that are commonly dangerous when exposed.
pub fn note_for(port: u16) -> Option<String> {
    let note = match port {
        21 => "FTP sends credentials in plaintext",
        23 => "Telnet is plaintext and legacy - never expose",
        25 => "SMTP may allow open relay / user enumeration",
        135 | 139 | 445 => "SMB/RPC exposed - check for EternalBlue-class issues",
        137 | 138 => "NetBIOS exposed - information leak",
        1433 | 3306 | 5432 => "database port exposed to the network",
        2049 => "NFS exposed - check exports",
        2375 => "Docker API without TLS = likely remote root",
        3389 => "RDP exposed - brute-force target",
        5900 => "VNC exposed - check authentication",
        6379 => "Redis - often unauthenticated",
        9200 | 9300 => "Elasticsearch - check for unauthenticated access",
        11211 => "Memcached - UDP amplification / data leak",
        27017 => "MongoDB - check auth is enabled",
        _ => return None,
    };
    Some(note.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ssh_banner() {
        assert_eq!(classify(2222, Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu")), "ssh");
    }

    #[test]
    fn detects_http_banner() {
        assert_eq!(classify(8080, Some("HTTP/1.1 200 OK | Server: nginx")), "http");
        assert_eq!(classify(443, Some("HTTP/1.1 301 Moved")), "https");
    }

    #[test]
    fn falls_back_to_port_table() {
        assert_eq!(classify(3306, None), "mysql");
        assert_eq!(classify(12345, None), "unknown");
    }

    #[test]
    fn notes_only_for_risky_ports() {
        assert!(note_for(23).is_some());
        assert!(note_for(80).is_none());
    }
}
