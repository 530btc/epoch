//! EPOCH node CLI (testnet).
//!
//! Rust port of `node/epoch-node` — same flags, same startup order:
//!   epoch-node [--datadir DIR] [--port 19333] [--rpc-port 19332]
//!              [--peers host:port,...] [--mine-to <address>]
//!
//! The built-in miner is OFF by default. If `--mine-to` is given, the
//! node mines in-process: loop getblocktemplate -> mine_block ->
//! chain.add_block (+ P2P broadcast); on rejection just re-loop, the
//! tip moved while mining.
//!
//! ASSUMED API CONTRACT (miner worker — see rust/README.md):
//!   - `epochcore::miner::mine_block(template: &Value, model: &Model,
//!     address: &str, stop: &AtomicBool) -> Option<Value>`
//!   - `chain.model_for_height(height: u64) -> Result<Model, String>`
//!   - `chain.default_miner_address: Option<String>` (pub field)
//!   - `params::TESTNET: ChainParams` (Clone), with `p2p_port` / `rpc_port`
//! If the miner lands with a different signature, this is the one call
//! site to adjust.
//!
//! Shutdown: Ctrl-C (SIGINT/SIGTERM via the ctrlc crate) sets the stop
//! flag; the main loop then stops RPC + P2P, logs the final height and
//! exits 0. The Rust binaries need no venv bootstrap shim (that was a
//! Python-only concern, implementation.md section 9 (f)).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;

use epochcore::chain::ChainState;
use epochcore::miner;
use epochcore::net::P2PNode;
use epochcore::params;
use epochcore::rpc::RPCServer;

fn default_datadir() -> String {
    match std::env::var("HOME") {
        Ok(h) if !h.is_empty() => format!("{}/.epoch-testnet", h),
        _ => ".epoch-testnet".to_string(),
    }
}

/// EPOCH node (testnet).
#[derive(Parser)]
#[command(name = "epoch-node", about = "EPOCH node (testnet)")]
struct Args {
    /// Chain data directory (blocks.jsonl lives here).
    #[arg(long, default_value_t = default_datadir())]
    datadir: String,

    /// P2P port (default 19333).
    #[arg(long, default_value_t = params::TESTNET.p2p_port)]
    port: u16,

    /// Local JSON-RPC port on 127.0.0.1 (default 19332).
    #[arg(long, default_value_t = params::TESTNET.rpc_port)]
    rpc_port: u16,

    /// Comma-separated initial peers host:port,...
    #[arg(long, default_value = "")]
    peers: String,

    /// If given, mine in-process paying coinbase to this address.
    #[arg(long)]
    mine_to: Option<String>,
}

fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("{:02}:{:02}:{:02}", h, m, s)
}

fn log_info(msg: &str) {
    eprintln!("{} INFO {}", timestamp(), msg);
}

fn log_warn(msg: &str) {
    eprintln!("{} WARNING {}", timestamp(), msg);
}

fn chain_lock(chain: &Arc<Mutex<ChainState>>) -> std::sync::MutexGuard<'_, ChainState> {
    chain.lock().unwrap_or_else(|e| e.into_inner())
}

/// In-process miner loop (mirrors epoch-node's `start_in_process_miner`):
/// getblocktemplate -> mine_block -> add_block (+ broadcast). Runs
/// until `stop` is set; a rejected block just means the tip moved.
fn miner_loop(
    chain: Arc<Mutex<ChainState>>,
    p2p: P2PNode,
    address: String,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::SeqCst) {
        let template = chain_lock(&chain).getblocktemplate(Some(&address));
        let height = template
            .get("height")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let model = match chain_lock(&chain).model_for_height(height) {
            Ok(m) => m,
            Err(e) => {
                log_warn(&format!("in-process miner iteration failed: {}", e));
                thread_sleep(1.0, &stop);
                continue;
            }
        };
        let block = miner::mine_block(&template, &model, &address, &stop);
        let Some(block) = block else {
            continue; // stopped, or the nonce space was exhausted
        };
        let (ok, err) = chain_lock(&chain).add_block(block.clone());
        if ok {
            log_info(&format!(
                "mined block height={} nonce={}",
                block["height"], block["nonce"]
            ));
            p2p.broadcast_block(&block);
        } else {
            // Tip moved while mining (another block arrived);
            // just loop and mine on the new tip.
            log_info(&format!(
                "mined block rejected ({}); re-mining on new tip",
                err.unwrap_or_default()
            ));
        }
    }
}

fn thread_sleep(secs: f64, stop: &Arc<AtomicBool>) {
    // Sleep in small slices so a stop request is honoured promptly.
    let deadline = std::time::Instant::now() + Duration::from_secs_f64(secs);
    while std::time::Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn main() {
    let args = Args::parse();
    let peers: Vec<String> = args
        .peers
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();

    let chain = Arc::new(Mutex::new(ChainState::new(
        params::TESTNET.clone(),
        Some(PathBuf::from(&args.datadir)),
    )));
    if let Some(addr) = &args.mine_to {
        chain_lock(&chain).default_miner_address = Some(addr.clone());
    }
    let p2p = P2PNode::new(Arc::clone(&chain), "0.0.0.0", args.port, peers);
    let rpc = match RPCServer::new(Arc::clone(&chain), Some(p2p.clone()), "127.0.0.1", args.rpc_port)
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("epoch-node: cannot start RPC: {}", e);
            std::process::exit(1);
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        if let Err(e) = ctrlc::set_handler(move || {
            stop.store(true, Ordering::SeqCst);
        }) {
            eprintln!("epoch-node: cannot install signal handler: {}", e);
            std::process::exit(1);
        }
    }

    if let Err(e) = p2p.start() {
        eprintln!("epoch-node: cannot start P2P: {}", e);
        std::process::exit(1);
    }
    if let Err(e) = rpc.start() {
        eprintln!("epoch-node: cannot start RPC: {}", e);
        p2p.stop();
        std::process::exit(1);
    }
    {
        let c = chain_lock(&chain);
        log_info(&format!(
            "EPOCH testnet node started: height={} tip={} p2p=:{} rpc=127.0.0.1:{} datadir={}",
            c.height(),
            c.tip_hash().unwrap_or_default(),
            args.port,
            args.rpc_port,
            args.datadir
        ));
    }

    if let Some(addr) = &args.mine_to {
        let chain = Arc::clone(&chain);
        let p2p = p2p.clone();
        let addr = addr.clone();
        let mine_to = addr.clone();
        let stop = Arc::clone(&stop);
        match std::thread::Builder::new()
            .name("in-process-miner".to_string())
            .spawn(move || miner_loop(chain, p2p, addr, stop))
        {
            // The JoinHandle is intentionally detached: the miner
            // thread is daemon-equivalent and exits with the process
            // (it also observes `stop`).
            Ok(_handle) => {
                log_info(&format!("in-process miner started, paying to {}", mine_to));
            }
            Err(e) => {
                log_warn(&format!(
                    "in-process miner NOT running (thread spawn failed: {}); use the separate epoch-miner program",
                    e
                ));
            }
        }
    }

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
    }
    let height = chain_lock(&chain).height();
    log_info(&format!("stopping node (height={})", height));
    rpc.stop();
    p2p.stop();
    // The miner thread is daemon-equivalent: it exits when the process
    // does (it also observes `stop`, so a join here would be safe but
    // is not required for a clean exit).
    std::process::exit(0);
}
