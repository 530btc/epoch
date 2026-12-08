//! EPOCH testnet miner CLI.
//!
//! Usage:
//!     epoch-miner --rpc-url http://127.0.0.1:19332 --address <ep1...> [--threads N]
//!
//! Loops forever: fetch a block template from the node over JSON-RPC,
//! mine it with the AI-model PoW puzzle, submit the block, repeat.
//! Testnet only; CPU-only (GPU path is future work -- see epochcore::miner).

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser;
use epochcore::miner::mine_forever;

#[derive(Parser)]
#[command(
    name = "epoch-miner",
    version,
    about = "EPOCH testnet miner (AI-model PoW, CPU-only)."
)]
struct Args {
    /// Node JSON-RPC URL
    #[arg(long, default_value = "http://127.0.0.1:19332")]
    rpc_url: String,

    /// Miner payout address (ep1...)
    #[arg(long)]
    address: String,

    /// Mining threads
    #[arg(long, default_value_t = 1)]
    threads: usize,
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.threads < 1 {
        eprintln!("error: --threads must be >= 1");
        return ExitCode::from(2);
    }
    if !args.address.starts_with("ep1") {
        println!(
            "warning: address {:?} does not look like an ep1 address; mining anyway",
            args.address
        );
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        let _ = ctrlc::set_handler(move || {
            stop.store(true, Ordering::SeqCst);
        });
    }
    mine_forever(&args.rpc_url, &args.address, args.threads, &stop);
    println!("\n[miner] stopped by user");
    ExitCode::SUCCESS
}
