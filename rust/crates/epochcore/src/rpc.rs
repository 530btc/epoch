//! Local HTTP JSON-RPC (docs/implementation.md section 6).
//!
//! Rust port of `src/epochcore/rpc.py` — that file is the spec.
//! Bound to 127.0.0.1 ONLY (never 0.0.0.0): this interface can submit
//! blocks and transactions to the local node.
//!
//! Methods (JSON-RPC 2.0, POST /, params as a list):
//!   getblockcount            -> int, number of blocks (genesis = 1)
//!   getbestblockhash         -> str, hex hash of the tip
//!   getblock [height|hash]   -> block dict, plus an extra "hash" field
//!   getbalance [address]     -> int, balance in uEPOCH
//!   listunspent [address]    -> [{"txid", "vout", "amount", "address"}],
//!                               sorted by (txid, vout)
//!   getblocktemplate [addr?] -> template for the next block
//!   submitblock [block]      -> {"accepted": bool, "error": str|null}
//!   sendrawtransaction [tx]  -> txid (hex) on success; JSON-RPC error
//!                               if the tx is invalid
//!   getrawmempool            -> [txid, ...] (sorted)
//!
//! Errors follow JSON-RPC 2.0. Unknown method -> -32601, invalid
//! params -> -32602, parse error -> -32700, internal error -> -32603
//! (never leaks a stack trace). GET / returns the node/methods info.
//!
//! `dispatch()` is a pure method usable in tests without the HTTP
//! server (mirrors rpc.py's `dispatch`).
//!
//! ASSUMED API CONTRACT (types/chain workers — see rust/README.md):
//! Written against the Python-shaped API; see net.rs for the full list.
//! In addition this module uses:
//!   - `chain.get_balance(&str) -> u64`
//!   - `chain.list_unspent(&str) -> Vec<serde_json::Value>`
//!     (each {"txid", "vout", "amount", "address"}, sorted by (txid, vout))
//!   - `chain.getblocktemplate(Option<&str>) -> serde_json::Value`
//!   - `chain.mempool: HashMap<String, Value>` (pub field, txid -> tx)
//!
//! Deviations from Python (deliberate, minor):
//!   - A non-string `getbalance`/`listunspent` argument returns 0 / []
//!     (Python's duck-typed comparison yields the same result).
//!   - A request body that is valid JSON but not an object gets -32603
//!     (Python raises AttributeError inside dispatch, which its generic
//!     handler also maps to -32603).
//!   - Non-GET/POST methods get 501 (Python's BaseHTTPRequestHandler
//!     also rejects unimplemented methods with 501).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

use serde_json::{json, Value};

use crate::chain::ChainState;
use crate::net::P2PNode;
use crate::types::block_hash;

/// All RPC methods, in the order rpc.py advertises them.
pub const RPC_METHODS: [&str; 9] = [
    "getblockcount",
    "getbestblockhash",
    "getblock",
    "getbalance",
    "listunspent",
    "getblocktemplate",
    "submitblock",
    "sendrawtransaction",
    "getrawmempool",
];

/// A JSON-RPC error (code + message), mirroring rpc.py's `RPCError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

struct Inner {
    chain: Arc<Mutex<ChainState>>,
    p2p: Option<P2PNode>,
    host: String,
    port: u16,
    running: AtomicBool,
    server: Mutex<Option<Arc<tiny_http::Server>>>,
    accept_handle: Mutex<Option<thread::JoinHandle<()>>>,
}

/// JSON-RPC server. Cheap to clone: clones share the same server
/// handle and running flag (the inner state lives behind one `Arc`).
#[derive(Clone)]
pub struct RPCServer {
    inner: Arc<Inner>,
}

fn json_response(body: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(body.to_string())
        .with_header(
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                .expect("static Content-Type header"),
        )
        .with_status_code(200)
}

fn get_info_body() -> String {
    json!({
        "jsonrpc": "2.0",
        "result": {"node": "epoch", "methods": RPC_METHODS},
        "id": Value::Null,
    })
    .to_string()
}

/// How Python renders a `getblock` argument inside "block not found: …".
fn display_param(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

impl RPCServer {
    /// `host` must be "127.0.0.1" (rpc.py raises ValueError otherwise).
    pub fn new(
        chain: Arc<Mutex<ChainState>>,
        p2p: Option<P2PNode>,
        host: &str,
        port: u16,
    ) -> Result<Self, String> {
        if host != "127.0.0.1" {
            return Err("RPC must bind to 127.0.0.1 only".to_string());
        }
        Ok(RPCServer {
            inner: Arc::new(Inner {
                chain,
                p2p,
                host: host.to_string(),
                port,
                running: AtomicBool::new(false),
                server: Mutex::new(None),
                accept_handle: Mutex::new(None),
            }),
        })
    }

    fn chain_lock(&self) -> MutexGuard<'_, ChainState> {
        self.inner
            .chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Port the server actually bound to (useful when `port` was 0).
    pub fn local_port(&self) -> Option<u16> {
        let server = self
            .inner
            .server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        server.server_addr().to_ip().map(|a| a.port())
    }

    // ------------------------------------------------------------ dispatch
    /// Pure dispatch: no HTTP involved, so tests can call it directly.
    /// `params` mirrors rpc.py: a JSON array stays a list, a single
    /// value becomes a one-element list, `None` becomes an empty list.
    pub fn dispatch(&self, method: &str, params: Option<&Value>) -> Result<Value, RpcError> {
        let plist: Vec<&Value> = match params {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(v) => vec![v],
            None => Vec::new(),
        };
        match method {
            "getblockcount" => Ok(Value::from(self.chain_lock().blocks.len())),
            "getbestblockhash" => Ok(self
                .chain_lock()
                .tip_hash()
                .map(Value::String)
                .unwrap_or(Value::Null)),
            "getblock" => {
                let arg = plist
                    .first()
                    .ok_or_else(|| RpcError::new(-32602, "getblock requires a height or hash"))?;
                let block = self.chain_lock().get_block(arg).ok_or_else(|| {
                    RpcError::new(-32602, format!("block not found: {}", display_param(arg)))
                })?;
                let hash = block_hash(&block)
                    .map_err(|e| RpcError::new(-32603, format!("internal error: {}", e)))?;
                let mut out = block.clone();
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("hash".to_string(), Value::String(hash));
                }
                Ok(out)
            }
            "getbalance" => {
                let arg = plist
                    .first()
                    .ok_or_else(|| RpcError::new(-32602, "getbalance requires an address"))?;
                // Non-string address: Python's `==` comparison against
                // stored addresses simply never matches, yielding 0.
                Ok(Value::from(match arg {
                    Value::String(s) => self.chain_lock().get_balance(s),
                    _ => 0,
                }))
            }
            "listunspent" => {
                let arg = plist
                    .first()
                    .ok_or_else(|| RpcError::new(-32602, "listunspent requires an address"))?;
                Ok(match arg {
                    Value::String(s) => Value::Array(self.chain_lock().list_unspent(s)),
                    _ => Value::Array(vec![]),
                })
            }
            "getblocktemplate" => {
                let address: Option<String> = plist.first().and_then(|p| match p {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(map) => map
                        .get("address")
                        .or_else(|| map.get("miner_address"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    _ => None,
                });
                Ok(self.chain_lock().getblocktemplate(address.as_deref()))
            }
            "submitblock" => {
                let block = plist
                    .first()
                    .filter(|v| v.is_object())
                    .ok_or_else(|| RpcError::new(-32602, "submitblock requires a block object"))?;
                let block = (*block).clone();
                let hash = block_hash(&block)
                    .map_err(|e| RpcError::new(-32603, format!("internal error: {}", e)))?;
                if self.chain_lock().block_by_hash.contains_key(&hash) {
                    return Ok(json!({"accepted": false, "error": "already have block"}));
                }
                let (ok, err) = self.chain_lock().add_block(block.clone());
                if ok {
                    if let Some(p2p) = &self.inner.p2p {
                        p2p.broadcast_block(&block);
                    }
                }
                Ok(json!({"accepted": ok, "error": err}))
            }
            "sendrawtransaction" => {
                let tx = plist
                    .first()
                    .filter(|v| v.is_object())
                    .ok_or_else(|| {
                        RpcError::new(-32602, "sendrawtransaction requires a tx object")
                    })?;
                let tx = (*tx).clone();
                let (ok, err, txid) = self.chain_lock().add_to_mempool(tx.clone());
                if !ok {
                    return Err(RpcError::new(
                        -32602,
                        format!("invalid tx: {}", err.unwrap_or_default()),
                    ));
                }
                if let Some(p2p) = &self.inner.p2p {
                    p2p.broadcast_tx(&tx);
                }
                Ok(txid.map(Value::String).unwrap_or(Value::Null))
            }
            "getrawmempool" => {
                let mut ids: Vec<String> =
                    self.chain_lock().mempool.keys().cloned().collect();
                ids.sort();
                Ok(Value::Array(ids.into_iter().map(Value::String).collect()))
            }
            _ => Err(RpcError::new(-32601, format!("unknown method: {}", method))),
        }
    }

    // ------------------------------------------------------------ HTTP
    /// Bind 127.0.0.1:`port` and spawn the accept thread; each request
    /// is then handled on its own spawned thread (mirrors rpc.py's
    /// ThreadingHTTPServer). A second call while running is a no-op.
    pub fn start(&self) -> Result<(), String> {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let server = match tiny_http::Server::http((self.inner.host.as_str(), self.inner.port)) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                self.inner.running.store(false, Ordering::SeqCst);
                return Err(format!("RPC bind failed: {}", e));
            }
        };
        *self
            .inner
            .server
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&server));
        let this = self.clone();
        let handle = thread::Builder::new()
            .name("rpc-server".to_string())
            .spawn(move || this.accept_loop(server))
            .map_err(|e| e.to_string())?;
        *self
            .inner
            .accept_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(())
    }

    /// Stop the accept loop (unblocks tiny_http's `recv()`) and join it.
    /// In-flight request threads are detached; the process exiting ends them.
    pub fn stop(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
        if let Some(server) = self
            .inner
            .server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            server.unblock();
        }
        if let Some(handle) = self
            .inner
            .accept_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }

    fn accept_loop(&self, server: Arc<tiny_http::Server>) {
        for request in server.incoming_requests() {
            if !self.inner.running.load(Ordering::SeqCst) {
                break;
            }
            let this = self.clone();
            let _ = thread::Builder::new()
                .name("rpc-request".to_string())
                .spawn(move || this.handle_request(request));
        }
    }

    fn handle_request(&self, mut request: tiny_http::Request) {
        use tiny_http::Method;
        let response = match request.method() {
            Method::Get => json_response(&get_info_body()),
            Method::Post => self.handle_post(&mut request),
            _ => tiny_http::Response::from_string(String::new()).with_status_code(501),
        };
        let _ = request.respond(response);
    }

    fn handle_post(
        &self,
        request: &mut tiny_http::Request,
    ) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
        let mut raw = Vec::new();
        if request.as_reader().read_to_end(&mut raw).is_err() {
            return json_response(
                &json!({"jsonrpc": "2.0", "error": {"code": -32700, "message": "parse error"}, "id": Value::Null}).to_string(),
            );
        }
        // Empty body: rpc.py treats it as `{}` (dispatch of a missing
        // method -> -32601), not as a parse error.
        let req: Value = if raw.iter().all(|b| b.is_ascii_whitespace()) {
            json!({})
        } else {
            match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(_) => {
                    return json_response(
                        &json!({"jsonrpc": "2.0", "error": {"code": -32700, "message": "parse error"}, "id": Value::Null}).to_string(),
                    );
                }
            }
        };
        let Some(obj) = req.as_object() else {
            return json_response(
                &json!({"jsonrpc": "2.0", "error": {"code": -32603, "message": "internal error: request must be a JSON object"}, "id": Value::Null}).to_string(),
            );
        };
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        let result = (|| -> Result<Value, RpcError> {
            let method = match obj.get("method") {
                Some(Value::String(s)) => s.as_str(),
                Some(other) => {
                    return Err(RpcError::new(
                        -32601,
                        format!("unknown method: {}", other),
                    ))
                }
                None => return Err(RpcError::new(-32601, "unknown method: null")),
            };
            // Never leak a panic (or a stack trace) over RPC: rpc.py
            // maps any unexpected exception to -32603.
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.dispatch(method, obj.get("params"))
            }))
            .map_err(|_| RpcError::new(-32603, "internal error: dispatch panicked"))?
        })();
        let body = match result {
            Ok(v) => json!({"jsonrpc": "2.0", "result": v, "id": id}),
            Err(e) => json!({"jsonrpc": "2.0", "error": {"code": e.code, "message": e.message}, "id": id}),
        };
        json_response(&body.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use crate::miner;
    use crate::params;
    use crate::types::compute_txid;
    use std::io::Read;
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    /// Mine the next block on `chain` paying coinbase to `address`.
    fn mine_on(chain: &Arc<Mutex<ChainState>>, address: &str) -> Value {
        let (tpl, model) = {
            let c = chain.lock().unwrap_or_else(|e| e.into_inner());
            let tpl = c.getblocktemplate(Some(address));
            let height = tpl.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
            let model = c.model_for_height(height).expect("model_for_height");
            (tpl, model)
        };
        let stop = AtomicBool::new(false);
        miner::mine_block(&tpl, &model, address, &stop).expect("mine_block found a block")
    }

    /// Build a signed tx spending `utxo` (mirrors test_chain.py
    /// `signed_spend`); the amount is read via list_unspent.
    fn signed_spend(
        chain: &Arc<Mutex<ChainState>>,
        sk: &[u8],
        pk: &[u8],
        utxo: (&str, u64),
        to_address: &str,
        amount: u64,
    ) -> Value {
        let (txid, vout) = utxo;
        let from_address = crypto::address_from_pubkey(pk).expect("from address");
        let value = {
            let c = chain.lock().unwrap_or_else(|e| e.into_inner());
            c.list_unspent(&from_address)
                .iter()
                .find(|u| u["txid"] == txid && u["vout"] == vout)
                .and_then(|u| u["amount"].as_u64())
                .expect("utxo exists")
        };
        let change = value - amount;
        let mut outputs = vec![json!({"address": to_address, "amount": amount})];
        if change > 0 {
            outputs.push(json!({"address": from_address, "amount": change}));
        }
        let mut tx = json!({
            "inputs": [{"txid": txid, "vout": vout, "pubkey": hex::encode(pk), "sig": ""}],
            "outputs": outputs,
        });
        let txid_new = compute_txid(&tx).expect("compute_txid");
        let sig = crypto::sign(sk, &hex::decode(&txid_new).expect("txid hex"))
            .expect("sign");
        tx["inputs"][0]["sig"] = Value::String(hex::encode(sig));
        tx
    }

    fn err_code(v: &Result<Value, RpcError>) -> Option<i32> {
        match v {
            Err(e) => Some(e.code),
            Ok(_) => None,
        }
    }

    /// dispatch() coverage mirroring test_chain.py section 8 (RPC).
    #[test]
    fn dispatch_covers_all_methods_and_errors() {
        let (miner_pk, miner_sk) = crypto::generate_keypair();
        let miner_addr = crypto::address_from_pubkey(&miner_pk).expect("miner address");
        let (other_pk, _other_sk) = crypto::generate_keypair();
        let other_addr = crypto::address_from_pubkey(&other_pk).expect("other address");
        let genesis_addr = params::GENESIS_ADDRESS.to_string();

        let chain = Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None)));
        let rpc = RPCServer::new(Arc::clone(&chain), None, "127.0.0.1", 19599)
            .expect("RPC binds loopback only");

        // getblockcount / getbestblockhash / getblock / getbalance /
        // listunspent on the genesis-only chain.
        assert_eq!(rpc.dispatch("getblockcount", None).unwrap(), json!(1));
        let tip = chain.lock().unwrap_or_else(|e| e.into_inner()).tip_hash();
        assert_eq!(
            rpc.dispatch("getbestblockhash", None).unwrap(),
            Value::String(tip.clone().expect("genesis tip"))
        );
        let b0 = rpc.dispatch("getblock", Some(&json!([0]))).unwrap();
        assert_eq!(b0["height"], json!(0));
        assert!(b0.get("hash").is_some(), "getblock adds a hash field");
        let b0h = rpc
            .dispatch("getblock", Some(&json!([tip.clone().unwrap()])))
            .unwrap();
        assert_eq!(b0h["height"], json!(0), "getblock by hash works");
        assert_eq!(err_code(&rpc.dispatch("getblock", None)), Some(-32602));
        assert_eq!(
            err_code(&rpc.dispatch("getblock", Some(&json!([99])))),
            Some(-32602)
        );
        assert_eq!(
            rpc.dispatch("getbalance", Some(&json!([genesis_addr]))).unwrap(),
            json!(5_000_000_000u64),
            "genesis balance is 50 EPOCH"
        );
        assert_eq!(
            err_code(&rpc.dispatch("getbalance", None)),
            Some(-32602)
        );
        let cb_txid0 = compute_txid(
            &chain
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .blocks[0]["txs"][0],
        )
        .expect("genesis coinbase txid");
        assert_eq!(
            rpc.dispatch("listunspent", Some(&json!([genesis_addr])))
                .unwrap(),
            json!([{"txid": cb_txid0, "vout": 0, "amount": 5_000_000_000u64, "address": genesis_addr}]),
            "listunspent genesis: 1 entry, 50 EPOCH"
        );
        assert_eq!(
            rpc.dispatch("listunspent", Some(&json!([miner_addr])))
                .unwrap(),
            json!([]),
            "listunspent empty address"
        );
        assert_eq!(
            err_code(&rpc.dispatch("listunspent", None)),
            Some(-32602)
        );

        // getblocktemplate carries model_seed.
        let tpl = rpc
            .dispatch("getblocktemplate", Some(&json!([miner_addr])))
            .unwrap();
        assert_eq!(tpl["height"], json!(1));
        assert_eq!(
            tpl["model_seed"].as_str().map(|s| s.len()),
            Some(64),
            "template model_seed present"
        );
        // Object-form address param.
        let tpl2 = rpc
            .dispatch(
                "getblocktemplate",
                Some(&json!([{"miner_address": miner_addr}])),
            )
            .unwrap();
        assert_eq!(tpl2["height"], json!(1));

        // submitblock: accept, then duplicate rejected.
        let blk = mine_on(&chain, &miner_addr);
        let res = rpc.dispatch("submitblock", Some(&json!([blk]))).unwrap();
        assert_eq!(res["accepted"], json!(true), "submitblock accepted");
        assert_eq!(rpc.dispatch("getblockcount", None).unwrap(), json!(2));
        let res2 = rpc.dispatch("submitblock", Some(&json!([blk]))).unwrap();
        assert_eq!(res2["accepted"], json!(false), "duplicate rejected");
        assert_eq!(
            err_code(&rpc.dispatch("submitblock", None)),
            Some(-32602)
        );
        let lu = rpc
            .dispatch("listunspent", Some(&json!([miner_addr])))
            .unwrap();
        let cb_txid1 = compute_txid(&blk["txs"][0]).expect("block 1 coinbase txid");
        assert_eq!(
            lu,
            json!([{"txid": cb_txid1, "vout": 0, "amount": 5_000_000_000u64, "address": miner_addr}]),
            "listunspent miner: 1 entry, 50 EPOCH"
        );

        // sendrawtransaction: valid spend, then duplicate + invalid.
        let spend = signed_spend(
            &chain,
            &miner_sk,
            &miner_pk,
            (&cb_txid1, 0),
            &other_addr,
            2_000_000_000,
        );
        let spend_txid = compute_txid(&spend).expect("spend txid");
        assert_eq!(
            rpc.dispatch("sendrawtransaction", Some(&json!([spend])))
                .unwrap(),
            Value::String(spend_txid.clone()),
            "sendrawtransaction returns txid"
        );
        assert_eq!(
            rpc.dispatch("getrawmempool", None).unwrap(),
            json!([spend_txid]),
            "mempool holds the spend"
        );
        assert_eq!(
            err_code(&rpc.dispatch("sendrawtransaction", Some(&json!([spend])))),
            Some(-32602),
            "duplicate sendrawtransaction errors"
        );
        let bad_spend = signed_spend(
            &chain,
            &miner_sk,
            &miner_pk,
            (&cb_txid1, 0),
            &other_addr,
            2_000_000_001,
        );
        // Same input already in mempool -> invalid.
        assert_eq!(
            err_code(&rpc.dispatch("sendrawtransaction", Some(&json!([bad_spend])))),
            Some(-32602),
            "invalid sendrawtransaction errors"
        );
        assert_eq!(
            err_code(&rpc.dispatch("sendrawtransaction", None)),
            Some(-32602)
        );

        // Unknown method.
        assert_eq!(
            err_code(&rpc.dispatch("nosuchmethod", None)),
            Some(-32601)
        );
    }

    fn http_raw(port: u16, request: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect RPC");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream.write_all(request.as_bytes()).expect("write request");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read response");
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// HTTP-level checks: parse error -32700, GET / info, valid POST.
    #[test]
    fn http_parse_error_and_get_info() {
        let chain = Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None)));
        let rpc =
            RPCServer::new(Arc::clone(&chain), None, "127.0.0.1", 19598).expect("RPC server");
        rpc.start().expect("RPC starts");
        // Wait for the listener to be up.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while rpc.local_port().is_none() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }

        let bad_body = "{not json";
        let resp = http_raw(
            19598,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                bad_body.len(),
                bad_body
            ),
        );
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(body.contains("\"code\":-32700"), "parse error -32700: {}", body);
        assert!(body.contains("\"id\":null"), "parse error id null: {}", body);

        let resp = http_raw(
            19598,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(body.contains("\"node\":\"epoch\""), "GET / node info: {}", body);
        assert!(
            body.contains("getblockcount") && body.contains("getrawmempool"),
            "GET / lists methods: {}",
            body
        );

        let good_body = r#"{"jsonrpc":"2.0","id":7,"method":"getblockcount","params":[]}"#;
        let resp = http_raw(
            19598,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                good_body.len(),
                good_body
            ),
        );
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(body.contains("\"result\":1"), "POST getblockcount: {}", body);
        assert!(body.contains("\"id\":7"), "POST echoes id: {}", body);

        rpc.stop();
    }

    /// RPC must refuse any host other than 127.0.0.1.
    #[test]
    fn rpc_rejects_non_loopback_host() {
        let chain = Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None)));
        assert!(RPCServer::new(chain, None, "0.0.0.0", 19597).is_err());
        assert!(RPCServer::new(
            Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None))),
            None,
            "127.0.0.1",
            19597
        )
        .is_ok());
    }
}
