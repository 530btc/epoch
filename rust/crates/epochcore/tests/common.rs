//! Shared helpers for the epochcore integration tests.
//!
//! * [`TempDir`] — a unique temp directory, removed on drop.
//! * [`MockRpc`] — a tiny in-process JSON-RPC server implementing
//!   `getbalance` / `listunspent` / `sendrawtransaction`, validating
//!   submitted transactions server-side the way a node must under
//!   docs/implementation.md §4 (recompute the txid from the unsigned
//!   skeleton, check each input's pubkey derives to the UTXO's address,
//!   verify each ML-DSA signature over the raw txid bytes, fee must be
//!   0). Mirrors the Python `MockRPC` in `tests/test_crypto_wallet.py`.
//! * [`MockNode`] — a minimal `getblocktemplate` / `submitblock` server
//!   for miner tests. Serves one template at a time; each accepted block
//!   advances the height and chains `prev_hash` to the accepted block's
//!   header hash. The model seed is fixed (mock simplification, as in
//!   the Python `MockNode` in `tests/test_model_miner.py`).
//! * [`bin_path`] — path to a built workspace binary (`epoch-miner`,
//!   `epoch-wallet`), building it on demand if missing.
//!
//! All servers are plain `std::net::TcpListener` + threads: no extra
//! test dependencies.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{json, Value};

use epochcore::crypto;
use epochcore::model::{check_pow, derive_model};
use epochcore::types::{block_hash, compute_txid};
use epochcore::wallet::Utxo;

/// 32-byte seed for the mock node / mock templates:
/// `sha256("epoch-0-genesis")`, exactly as in the Python tests.
pub fn genesis_seed() -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(b"epoch-0-genesis").into()
}

// ---------------------------------------------------------------------------
// TempDir
// ---------------------------------------------------------------------------

static TEMPDIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique temporary directory, removed when dropped.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n = TEMPDIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "epoch-test-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/JSON-RPC server plumbing (std only)
// ---------------------------------------------------------------------------

/// Read one HTTP request (headers + `Content-Length` body) and return the
/// parsed JSON body. `None` on EOF / malformed input.
fn read_json_request(stream: &TcpStream) -> Option<Value> {
    let mut reader = BufReader::new(stream);
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let line = line.trim_end().to_string();
        if line.is_empty() {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn write_json_response(mut stream: &TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn envelope(id: &Value, result: Option<Value>, error: Option<Value>) -> String {
    let mut obj = json!({"jsonrpc": "2.0", "id": id});
    if let Some(e) = error {
        obj["error"] = e;
    } else {
        obj["result"] = result.unwrap_or(Value::Null);
    }
    obj.to_string()
}

fn rpc_error(code: i64, message: &str) -> Value {
    json!({"code": code, "message": message})
}

/// Serve JSON-RPC requests on `listener` until `stop` is set.
/// `dispatch` maps (method, params, id) to a response body string.
fn serve_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    dispatch: Arc<dyn Fn(&str, &[Value], &Value) -> String + Send + Sync>,
) {
    listener.set_nonblocking(true).expect("nonblocking listener");
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let dispatch = Arc::clone(&dispatch);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let Some(req) = read_json_request(&stream) else {
                        return;
                    };
                    let method = req
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let params: Vec<Value> = req
                        .get("params")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let body = dispatch(&method, &params, &id);
                    write_json_response(&stream, &body);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

struct ServerHandle {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ServerHandle {
    fn start<F>(dispatch: F) -> Self
    where
        F: Fn(&str, &[Value], &Value) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock server");
        let port = listener.local_addr().expect("local addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            serve_loop(listener, stop_clone, Arc::new(dispatch));
        });
        ServerHandle {
            url: format!("http://127.0.0.1:{port}"),
            stop,
            handle: Some(handle),
        }
    }

    fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------
// MockRpc — wallet mock node
// ---------------------------------------------------------------------------

/// In-process mock node for wallet tests. `utxos` is the initial UTXO set.
pub struct MockRpc {
    server: ServerHandle,
    accepted: Arc<Mutex<Vec<Value>>>,
}

impl MockRpc {
    pub fn new(utxos: Vec<Utxo>) -> Self {
        let utxos = Arc::new(Mutex::new(utxos));
        let accepted: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let u = Arc::clone(&utxos);
        let a = Arc::clone(&accepted);
        let server = ServerHandle::start(move |method, params, id| {
            let first = params.first().cloned().unwrap_or(Value::Null);
            match method {
                "getbalance" => {
                    let addr = first.as_str().unwrap_or("");
                    let total: u64 = u
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .filter(|x| x.address == addr)
                        .map(|x| x.amount)
                        .sum();
                    envelope(id, Some(json!(total)), None)
                }
                "listunspent" => {
                    let addr = first.as_str().unwrap_or("");
                    let list: Vec<Value> = u
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .filter(|x| x.address == addr)
                        .map(|x| {
                            json!({"txid": x.txid, "vout": x.vout, "amount": x.amount, "address": x.address})
                        })
                        .collect();
                    envelope(id, Some(Value::Array(list)), None)
                }
                "sendrawtransaction" => {
                    let tx = first.clone();
                    match validate_tx(&tx, &u) {
                        Ok(txid) => {
                            a.lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(tx.clone());
                            envelope(id, Some(Value::String(txid)), None)
                        }
                        Err(msg) => envelope(id, None, Some(rpc_error(-32602, &msg))),
                    }
                }
                _ => envelope(id, None, Some(rpc_error(-32601, "unknown method"))),
            }
        });
        MockRpc {
            server,
            accepted,
        }
    }

    pub fn url(&self) -> &str {
        &self.server.url
    }

    pub fn accepted(&self) -> Vec<Value> {
        self.accepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn close(&mut self) {
        self.server.close();
    }
}

/// Server-side validation mirroring the §4 rules; returns the txid on success.
fn validate_tx(tx: &Value, utxos: &Arc<Mutex<Vec<Utxo>>>) -> Result<String, String> {
    let txid = compute_txid(tx).map_err(|e| format!("bad tx: {e}"))?;
    let txid_bytes = hex::decode(&txid).map_err(|e| format!("bad txid hex: {e}"))?;
    let inputs = tx
        .get("inputs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "tx has no inputs".to_string())?;
    let mut spent: u64 = 0;
    let utxo_list = utxos.lock().unwrap_or_else(|e| e.into_inner());
    for inp in inputs {
        let itxid = inp.get("txid").and_then(|v| v.as_str()).unwrap_or("");
        let vout = inp.get("vout").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
        let m = utxo_list
            .iter()
            .find(|u| u.txid == itxid && u.vout == vout)
            .ok_or_else(|| format!("input not in UTXO set: {itxid}:{vout}"))?;
        let pubkey = hex::decode(inp.get("pubkey").and_then(|v| v.as_str()).unwrap_or(""))
            .map_err(|_| "pubkey is not hex".to_string())?;
        if crypto::address_from_pubkey(&pubkey).map_err(|e| e.to_string())? != m.address {
            return Err("pubkey does not match UTXO address".to_string());
        }
        let sig = hex::decode(inp.get("sig").and_then(|v| v.as_str()).unwrap_or(""))
            .map_err(|_| "sig is not hex".to_string())?;
        if !crypto::verify(&pubkey, &txid_bytes, &sig) {
            return Err("signature verification failed".to_string());
        }
        spent += m.amount;
    }
    let total_out: u64 = tx
        .get("outputs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "tx has no outputs".to_string())?
        .iter()
        .map(|o| o.get("amount").and_then(|v| v.as_u64()).unwrap_or(0))
        .sum();
    if spent != total_out {
        return Err("fee must be 0 in this wallet's txs".to_string());
    }
    Ok(txid)
}

// ---------------------------------------------------------------------------
// MockNode — miner mock node
// ---------------------------------------------------------------------------

struct NodeState {
    height: u64,
    prev_hash: String,
    accepted: Vec<Value>,
}

/// Minimal `getblocktemplate` / `submitblock` server for miner tests.
pub struct MockNode {
    server: ServerHandle,
    state: Arc<Mutex<NodeState>>,
}

impl MockNode {
    pub fn new() -> Self {
        let state = Arc::new(Mutex::new(NodeState {
            height: 1,
            prev_hash: "00".repeat(32),
            accepted: Vec::new(),
        }));
        let s = Arc::clone(&state);
        let server = ServerHandle::start(move |method, params, id| {
            let mut st = s.lock().unwrap_or_else(|e| e.into_inner());
            match method {
                "getblocktemplate" => {
                    let tpl = json!({
                        "height": st.height,
                        "prev_hash": st.prev_hash,
                        "timestamp": 1796000000 + st.height,
                        "target_bits": 12,
                        "txs": [],
                        "coinbase_value": 5_000_000_000u64,
                        "model_seed": hex::encode(genesis_seed()),
                    });
                    envelope(id, Some(tpl), None)
                }
                "submitblock" => {
                    let Some(block) = params.first().cloned() else {
                        return envelope(id, None, Some(rpc_error(-32602, "submitblock requires a block")));
                    };
                    let model = derive_model(&genesis_seed());
                    if block.get("height").and_then(|v| v.as_u64()) != Some(st.height) {
                        return envelope(id, None, Some(rpc_error(-1, "stale height")));
                    }
                    let ok = check_pow(
                        block.get("prev_hash").and_then(|v| v.as_str()).unwrap_or(""),
                        block.get("merkle_root").and_then(|v| v.as_str()).unwrap_or(""),
                        block.get("timestamp").and_then(|v| v.as_u64()).unwrap_or(0),
                        block.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0),
                        block.get("target_bits").and_then(|v| v.as_i64()).unwrap_or(0),
                        &model,
                    );
                    if !ok {
                        return envelope(id, None, Some(rpc_error(-1, "bad PoW")));
                    }
                    let hash = match block_hash(&block) {
                        Ok(h) => h,
                        Err(e) => return envelope(id, None, Some(rpc_error(-1, &e))),
                    };
                    st.accepted.push(block);
                    st.prev_hash = hash;
                    st.height += 1;
                    envelope(id, Some(Value::String("accepted".to_string())), None)
                }
                _ => envelope(id, None, Some(rpc_error(-32601, "unknown method"))),
            }
        });
        MockNode { server, state }
    }

    pub fn url(&self) -> &str {
        &self.server.url
    }

    pub fn accepted(&self) -> Vec<Value> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accepted
            .clone()
    }

    pub fn close(&mut self) {
        self.server.close();
    }
}

// ---------------------------------------------------------------------------
// Workspace binaries
// ---------------------------------------------------------------------------

/// Path to a built workspace binary (`epoch-miner`, `epoch-wallet`),
/// building it on demand if it is missing (so `cargo test -p epochcore`
/// works standalone).
pub fn bin_path(name: &str) -> PathBuf {
    let dir = match std::env::var("CARGO_TARGET_DIR") {
        Ok(d) => PathBuf::from(d).join("debug"),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug"),
    };
    let path = dir.join(name);
    if !path.exists() {
        let status = std::process::Command::new("cargo")
            .args(["build", "-p", name])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    std::env::var("HOME").unwrap_or_default() + "/.cargo/bin",
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .status();
        match status {
            Ok(s) if s.success() && path.exists() => {}
            _ => panic!(
                "binary {name} not found at {} and `cargo build -p {name}` did not produce it; run `cargo build -p {name}` first",
                path.display()
            ),
        }
    }
    path
}
