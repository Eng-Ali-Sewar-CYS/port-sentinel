//! Concurrent TCP connect scan.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::banner;

#[derive(Debug, Clone, Serialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
    pub note: Option<String>,
}

/// Resolve a host name or IP literal into a de-duplicated IP list.
pub async fn resolve(target: &str) -> Result<Vec<IpAddr>, String> {
    let mut addrs = Vec::new();
    for sa in tokio::net::lookup_host((target, 80))
        .await
        .map_err(|e| format!("cannot resolve {target}: {e}"))?
    {
        let ip = sa.ip();
        if !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    if addrs.is_empty() {
        return Err(format!("no addresses found for {target}"));
    }
    Ok(addrs)
}

/// Scan every (ip, port) pair with a concurrency cap.
pub async fn scan(
    ips: &[IpAddr],
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    grab_banners: bool,
) -> Vec<OpenPort> {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set = JoinSet::new();

    for &ip in ips {
        for &port in ports {
            let sem = Arc::clone(&sem);
            set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return None;
                };
                let addr = SocketAddr::new(ip, port);
                let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
                    .await
                    .ok()
                    .and_then(|r| r.ok())?;

                let mut stream = stream;
                let banner = if grab_banners {
                    banner::grab(&mut stream, banner::needs_http_probe(port)).await
                } else {
                    None
                };
                let service = banner::classify(port, banner.as_deref());
                Some(OpenPort {
                    port,
                    service,
                    banner,
                    note: banner::note_for(port),
                })
            });
        }
    }

    let mut open = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(p)) = res {
            open.push(p);
        }
    }
    open.sort_by_key(|p| p.port);
    open
}
