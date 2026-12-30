//! port-sentinel - fast async TCP port scanner with banner grabbing.
//!
//! Educational / authorized-use only. Only scan hosts you own or have
//! written permission to test.

mod banner;
mod ports;
mod scan;

use clap::Parser;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "port-sentinel",
    version,
    author,
    about = "Fast async TCP port scanner with banner grabbing and service fingerprinting"
)]
struct Cli {
    /// Target host name or IP address
    target: String,

    /// Ports to scan: "80,443" | "1-1024" | "top" | "all" | "top,8080-8090"
    #[arg(short, long, default_value = "top")]
    ports: String,

    /// Per-port connection timeout in milliseconds
    #[arg(short, long, default_value_t = 800)]
    timeout: u64,

    /// Maximum number of concurrent connections
    #[arg(short, long, default_value_t = 512)]
    concurrency: usize,

    /// Do not grab service banners
    #[arg(long)]
    no_banner: bool,

    /// Output machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let port_list = match ports::parse(&cli.ports) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: invalid --ports value: {e}");
            std::process::exit(2);
        }
    };

    let ips = match scan::resolve(&cli.target).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let started = Instant::now();
    let open = scan::scan(
        &ips,
        &port_list,
        Duration::from_millis(cli.timeout),
        cli.concurrency,
        !cli.no_banner,
    )
    .await;
    let elapsed = started.elapsed();

    if cli.json {
        let report = serde_json::json!({
            "target": cli.target,
            "addresses": ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
            "ports_scanned": port_list.len(),
            "open_ports": open,
            "elapsed_ms": elapsed.as_millis() as u64,
        });
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }

    println!("port-sentinel 0.1.0");
    println!("Target      : {} ({})", cli.target, ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "));
    println!("Ports       : {} ports", port_list.len());
    println!("Timeout     : {} ms   Concurrency: {}", cli.timeout, cli.concurrency);
    println!("{}", "-".repeat(78));

    if open.is_empty() {
        println!("No open ports found.");
    } else {
        println!("{:<7} {:<6} {:<14} {}", "PORT", "STATE", "SERVICE", "BANNER / NOTE");
        println!("{}", "-".repeat(78));
        for p in &open {
            let detail = match (&p.banner, &p.note) {
                (Some(b), Some(n)) => format!("{b}   [{n}]"),
                (Some(b), None) => b.clone(),
                (None, Some(n)) => format!("({n})"),
                (None, None) => String::new(),
            };
            println!("{:<7} {:<6} {:<14} {}", p.port, "open", p.service, truncate(&detail, 100));
        }
        println!("{}", "-".repeat(78));
    }

    println!(
        "{} open port(s) out of {} scanned in {:.2}s",
        open.len(),
        port_list.len(),
        elapsed.as_secs_f64()
    );
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}
