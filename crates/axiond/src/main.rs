//! `axiond` — Axion hardened encrypted vault daemon.

mod ai;
mod audit;
mod flux_bridge;
mod ipc;
mod peer;
mod proxy;
mod ssh_agent;
mod state;

use std::path::PathBuf;
use std::sync::Arc;

fn default_home() -> PathBuf {
    if let Ok(p) = std::env::var("AXION_HOME") {
        return PathBuf::from(p);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".axion")
}

fn main() {
    // Hardening first: disable core dumps (RLIMIT_CORE=0) and set umask 0077.
    state::harden_process();

    let mut home = default_home();
    let mut listen: Option<String> = None;
    let mut remote_override: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--home" => {
                if let Some(v) = args.next() {
                    home = PathBuf::from(v);
                }
            }
            "--listen" => {
                listen = args.next();
            }
            "--remote" => {
                remote_override = args.next();
            }
            "--version" | "-V" => {
                println!("axiond {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => {
                println!("axiond [--home DIR] [--listen TAILSCALE_IP:PORT] [--remote URL]");
                return;
            }
            other => {
                eprintln!("axiond: unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let peer_cfg = state::read_peer_config(&home);
    let effective_remote = remote_override
        .or(peer_cfg.remote_url)
        .filter(|s| !s.trim().is_empty());

    if let Some(remote_url) = effective_remote {
        if peer_cfg.sync_token.trim().is_empty() {
            eprintln!("axiond: sync_token missing in sync.json for remote proxy mode");
            std::process::exit(2);
        }
        if let Err(e) = proxy::run_remote_proxy(home, remote_url, peer_cfg.sync_token) {
            eprintln!("axiond: remote proxy fatal: {e}");
            std::process::exit(1);
        }
        return;
    }

    let st = state::DaemonState::init(home, listen);
    peer::spawn_peer_server(Arc::clone(&st));
    peer::spawn_background_workers(Arc::clone(&st));
    ssh_agent::spawn_ssh_agent(Arc::clone(&st));

    if let Err(e) = ipc::run_ipc_server(st) {
        eprintln!("axiond: fatal: {e}");
        std::process::exit(1);
    }
}
