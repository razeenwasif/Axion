//! `axiond` — Axion encrypted vault daemon.
//!
//! Runs locally (and on your Mac mini peer): serves the owner-only Unix socket
//! at `~/.axion/axiond.sock` for Axion.app, the `axion` CLI, and Flux browser,
//! and optionally listens on a TCP address (e.g. Tailscale `0.0.0.0:4747`) for
//! authenticated E2E-encrypted peer sync.

mod flux_bridge;
mod ipc;
mod peer;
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
    let mut home = default_home();
    let mut listen: Option<String> = None;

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
            "--version" | "-V" => {
                println!("axiond {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => {
                println!("axiond [--home DIR] [--listen ADDR:PORT]");
                return;
            }
            other => {
                eprintln!("axiond: unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let st = state::DaemonState::init(home, listen);
    peer::spawn_peer_server(Arc::clone(&st));
    peer::spawn_background_workers(Arc::clone(&st));

    if let Err(e) = ipc::run_ipc_server(st) {
        eprintln!("axiond: fatal: {e}");
        std::process::exit(1);
    }
}
