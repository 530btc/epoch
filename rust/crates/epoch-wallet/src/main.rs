//! epoch-wallet — EPOCH testnet command-line wallet.
//!
//! Usage:
//!     epoch-wallet new [--datadir DIR]
//!     epoch-wallet address [--datadir DIR]
//!     epoch-wallet balance <address> [--rpc-url URL]
//!     epoch-wallet send --to <address> --amount <EPOCH> [--datadir DIR] [--rpc-url URL]
//!
//! Amounts are given in EPOCH (decimal) and converted to integer uEPOCH
//! (1 EPOCH = 10^8 uEPOCH). Non-positive amounts and amounts that are not a
//! whole number of uEPOCH are rejected.
//!
//! Default datadir: ~/.epoch   Default RPC URL: http://127.0.0.1:19332
//! Keystore: <datadir>/wallet.json (mode 0600, plaintext secret key — testnet
//! only; protect the file, never share it).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use epochcore::types::compute_txid;
use epochcore::wallet::{
    build_tx, default_datadir, get_balance, load_wallet, new_wallet, send_tx, validate_address,
    UEPOCH_PER_EPOCH,
};

#[derive(Parser)]
#[command(
    name = "epoch-wallet",
    version,
    about = "EPOCH testnet wallet (ML-DSA keys, see docs/implementation.md)."
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new wallet in --datadir
    New {
        #[arg(long, default_value_os_t = default_datadir())]
        datadir: PathBuf,
    },
    /// Print this wallet's address
    Address {
        #[arg(long, default_value_os_t = default_datadir())]
        datadir: PathBuf,
    },
    /// Show an address balance via RPC
    Balance {
        address: String,
        #[arg(long, default_value = "http://127.0.0.1:19332")]
        rpc_url: String,
    },
    /// Send EPOCH to an address
    Send {
        #[arg(long)]
        to: String,
        /// Amount in EPOCH (decimal, e.g. 1.5)
        #[arg(long)]
        amount: String,
        #[arg(long, default_value_os_t = default_datadir())]
        datadir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:19332")]
        rpc_url: String,
    },
}

/// Parse an EPOCH decimal amount into integer uEPOCH.
///
/// Manual decimal-string parsing — NOT floats — mirroring Python's
/// `Decimal` handling in the reference CLI:
/// * rejects non-numeric text, NaN / infinite values,
/// * rejects non-positive amounts,
/// * rejects amounts that are not a whole number of uEPOCH
///   (e.g. 0.000000001 EPOCH = 0.1 uEPOCH).
/// Scientific notation (`1e2`) and surrounding whitespace are accepted,
/// as `Decimal` accepts them. Underscores inside the digits are rejected
/// (Python's `Decimal` accepts them; this CLI does not).
pub fn parse_amount_epoch(text: &str) -> Result<u64, String> {
    let s = text.trim();
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "nan" | "+nan" | "-nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity"
            | "-infinity"
    ) {
        return Err(format!("invalid amount {text:?}: not a finite number"));
    }
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    // Split off an optional exponent.
    let (mantissa, exp_str) = match rest.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (rest, None),
    };
    let exp: i64 = match exp_str {
        None => 0,
        Some(e) => {
            let (eneg, digits) = match e.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, e.strip_prefix('+').unwrap_or(e)),
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid amount {text:?}: not a decimal number"));
            }
            // Saturate absurd exponents: anything beyond +/-1_000_000 is
            // either astronomically large (overflow error below) or
            // zero (not-a-whole-uEPOCH error below) either way.
            match digits.parse::<i64>() {
                Ok(v) => {
                    if eneg {
                        v.saturating_neg().max(-1_000_000)
                    } else {
                        v.min(1_000_000)
                    }
                }
                Err(_) => {
                    if eneg {
                        -1_000_000
                    } else {
                        1_000_000
                    }
                }
            }
        }
    };
    // Mantissa: digits with at most one '.'; at least one digit total.
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(format!("invalid amount {text:?}: not a decimal number"));
            }
            (i, f)
        }
        None => (mantissa, ""),
    };
    if int_part.is_empty() && frac_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid amount {text:?}: not a decimal number"));
    }
    if neg {
        return Err(format!("invalid amount {text:?}: must be positive"));
    }
    // Exact integer arithmetic: value_uEPOCH = digits * 10^(exp - frac + 8).
    let mut digits = format!("{int_part}{frac_part}");
    while digits.starts_with('0') && digits.len() > 1 {
        digits.remove(0);
    }
    if digits.bytes().all(|b| b == b'0') {
        return Err(format!("invalid amount {text:?}: must be positive"));
    }
    let mut value: u128 = 0;
    for b in digits.bytes() {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u128))
            .ok_or_else(|| format!("invalid amount {text:?}: amount too large"))?;
    }
    let scale = exp - frac_part.len() as i64 + 8; // 8 = log10(UEPOCH_PER_EPOCH)
    let result: u128 = if scale >= 0 {
        let mul = 10u128
            .checked_pow(scale as u32)
            .ok_or_else(|| format!("invalid amount {text:?}: amount too large"))?;
        value
            .checked_mul(mul)
            .ok_or_else(|| format!("invalid amount {text:?}: amount too large"))?
    } else {
        let div = 10u128
            .checked_pow((-scale) as u32)
            .ok_or_else(|| format!("invalid amount {text:?}: amount too large"))?;
        if value % div != 0 {
            return Err(format!(
                "invalid amount {text:?}: not a whole number of uEPOCH \
                 (1 EPOCH = {UEPOCH_PER_EPOCH} uEPOCH)"
            ));
        }
        value / div
    };
    if result == 0 {
        return Err(format!("invalid amount {text:?}: must be positive"));
    }
    u64::try_from(result)
        .map_err(|_| format!("invalid amount {text:?}: amount too large"))
}

/// Format a uEPOCH balance as EPOCH the way Python's
/// `Decimal(balance) / UEPOCH_PER_EPOCH` prints it: plain decimal
/// notation, except values whose adjusted exponent is < -6 print in
/// scientific notation (e.g. 1 uEPOCH -> "1E-8", 50 uEPOCH -> "5E-7").
fn format_epoch(balance: u64) -> String {
    if balance == 0 {
        return "0".to_string();
    }
    let s = balance.to_string();
    let trailing_zeros = s.bytes().rev().take_while(|&b| b == b'0').count();
    let coeff = &s[..s.len() - trailing_zeros];
    if trailing_zeros > 8 {
        // Integral value larger than the divisor's scale: coeff followed
        // by (trailing_zeros - 8) zeros, exponent 0 (plain).
        return format!("{}{}", coeff, "0".repeat(trailing_zeros - 8));
    }
    let exp: i64 = trailing_zeros as i64 - 8; // <= 0
    let len = coeff.len() as i64;
    let adjusted = exp + len - 1;
    if adjusted < -6 {
        let mantissa = if coeff.len() == 1 {
            coeff.to_string()
        } else {
            format!("{}.{}", &coeff[..1], &coeff[1..])
        };
        return format!("{mantissa}E{adjusted}");
    }
    let pos = len + exp; // decimal-point position from the left
    if pos <= 0 {
        format!("0.{}{}", "0".repeat((-pos) as usize), coeff)
    } else if pos >= len {
        format!("{}{}", coeff, "0".repeat((pos - len) as usize))
    } else {
        format!("{}.{}", &coeff[..pos as usize], &coeff[pos as usize..])
    }
}

fn cmd_new(datadir: &PathBuf) -> ExitCode {
    match new_wallet(datadir) {
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
        Ok(wallet) => {
            println!("Created new testnet wallet in {}", datadir.display());
            println!("Address: {}", wallet.address);
            println!("Keep the keystore file private — it holds the secret key in plaintext.");
            ExitCode::SUCCESS
        }
    }
}

fn cmd_address(datadir: &PathBuf) -> ExitCode {
    match load_wallet(datadir) {
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
        Ok(wallet) => {
            println!("{}", wallet.address);
            ExitCode::SUCCESS
        }
    }
}

fn cmd_balance(address: &str, rpc_url: &str) -> ExitCode {
    if !validate_address(address) {
        eprintln!("error: invalid EPOCH address: {address:?}");
        return ExitCode::from(1);
    }
    match get_balance(rpc_url, address) {
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
        Ok(balance) => {
            println!("{balance} uEPOCH ({} EPOCH)", format_epoch(balance));
            ExitCode::SUCCESS
        }
    }
}

fn cmd_send(to: &str, amount: &str, datadir: &PathBuf, rpc_url: &str) -> ExitCode {
    let amount_u = match parse_amount_epoch(amount) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    if !validate_address(to) {
        eprintln!("error: invalid recipient address: {to:?}");
        return ExitCode::from(1);
    }
    let wallet = match load_wallet(datadir) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    if wallet.address == to {
        eprintln!("error: sending to your own address is a no-op");
        return ExitCode::from(1);
    }
    let tx = match build_tx(
        rpc_url,
        &wallet.address,
        to,
        amount_u,
        &wallet.seckey,
        &wallet.pubkey,
    ) {
        Ok(tx) => tx,
        Err(e) => {
            eprintln!("error: cannot build transaction: {e}");
            return ExitCode::from(1);
        }
    };
    let txid = match compute_txid(&tx) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot compute txid: {e}");
            return ExitCode::from(1);
        }
    };
    println!("Transaction {txid}:");
    println!("  {amount_u} uEPOCH ({amount} EPOCH) -> {to}");
    match send_tx(rpc_url, &tx) {
        Ok(result) => {
            println!("Submitted. Node returned: {result}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: node rejected transaction: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    match args.command {
        Command::New { datadir } => cmd_new(&datadir),
        Command::Address { datadir } => cmd_address(&datadir),
        Command::Balance { address, rpc_url } => cmd_balance(&address, &rpc_url),
        Command::Send {
            to,
            amount,
            datadir,
            rpc_url,
        } => cmd_send(&to, &amount, &datadir, &rpc_url),
    }
}
