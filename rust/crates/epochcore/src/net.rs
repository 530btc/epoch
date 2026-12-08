//! P2P over TCP, newline-delimited JSON (docs/implementation.md section 6).
//!
//! Rust port of `src/epochcore/net.py` — that file is the spec; this
//! module mirrors it message for message and path for path.
//!
//! Messages (each one JSON object, one per line):
//!   version {"type": "version", "height": <int>}
//!   inv     {"type": "inv", "hashes": [<block hash>, ...]}
//!   getdata {"type": "getdata", "hashes": [<block hash>, ...]}
//!   block   {"type": "block", "block": <block dict>}
//!   tx      {"type": "tx", "tx": <tx dict>}
//!   ping    {"type": "ping"}
//!   pong    {"type": "pong"}
//!
//! Behaviour (mirrors net.py):
//!   - On connect (in or out) we send our version and an inv of our tip.
//!   - inv: for each unknown hash, send getdata.
//!   - getdata: reply with the requested blocks we have (chain or orphans).
//!   - block: if it extends our tip, add it (validates via ChainState).
//!     Otherwise store it as an orphan, request its parent, and try to
//!     assemble a full candidate chain and reorg to it if longer and valid.
//!   - tx: add to mempool if valid; rebroadcast to other peers.
//!   - ping -> pong; unknown types ignored.
//!
//! Threading: one listener thread (non-blocking accept, polled) + one
//! thread per connection, mirroring Python's daemon threads. Sockets
//! have a 5 s read timeout so `stop()` is prompt.
//!
//! ASSUMED API CONTRACT (types/chain workers — see rust/README.md):
//! The chain worker owns `crate::chain::ChainState` and `crate::types`.
//! This module was written against the Python-shaped API:
//!   - `ChainState::new(params: ChainParams, datadir: Option<PathBuf>)`
//!   - `chain.height() -> u64`, `chain.tip_hash() -> Option<String>`
//!   - `chain.blocks: Vec<serde_json::Value>` (pub field, indexed by height)
//!   - `chain.block_by_hash: HashMap<String, usize>` (pub field, hash -> height)
//!   - `chain.get_block(&Value) -> Option<Value>` (int height or hash string)
//!   - `chain.add_block(Value) -> (bool, Option<String>)`
//!   - `chain.reorg_to_chain(Vec<Value>) -> (bool, Option<String>)`
//!   - `chain.add_to_mempool(Value) -> (bool, Option<String>, Option<String>)`
//!   - `crate::types::block_hash(&Value) -> Result<String, String>`
//! If any of these land with a different shape, this module needs the
//! corresponding one-line call-site fix — the logic itself is unchanged.
//!
//! Deviations from Python (deliberate, all noted where they occur):
//!   - `SO_REUSEADDR`: Rust std sets it on Unix listening sockets, so
//!     there is no socket2 call to make. The Python deep-fork test
//!     quirk still applies (an old listener's accept loop can hold the
//!     port briefly after `stop()`), so tests restart on fresh ports.
//!   - Orphan walk-back / forward extension stop on a repeated hash
//!     instead of looping forever (Python would hang on a crafted
//!     orphan cycle; a cycle cannot be built from real blocks, whose
//!     hashes commit to their prev_hash).
//!   - A 16 MiB cap on one buffered line: Python grows the buffer
//!     without bound; a peer sending more without a newline is dropped.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::chain::ChainState;
use crate::types::block_hash;

/// How long a peer connection may idle before its read times out and
/// the loop re-checks the running flag (mirrors net.py RECV_TIMEOUT).
pub const RECV_TIMEOUT: Duration = Duration::from_secs(5);
/// Accept-loop poll interval while no peer is connecting.
const ACCEPT_POLL: Duration = Duration::from_millis(50);
/// Safety cap on one buffered line (see module docs).
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

type PeerId = u64;

struct Peer {
    sock: Arc<TcpStream>,
    /// Serialises concurrent writes to this peer (several threads can
    /// broadcast at once; without it two messages could interleave).
    send_lock: Mutex<()>,
    /// Remote address, as passed to `connect_to` / seen on accept
    /// (mirrors net.py's peer "addr"; kept for debugging).
    #[allow(dead_code)]
    addr: String,
    /// Last advertised height from this peer's version message
    /// (recorded like net.py; not used for decisions).
    height: Mutex<Option<u64>>,
}

struct Inner {
    chain: Arc<Mutex<ChainState>>,
    host: String,
    port: u16,
    peer_addrs: Vec<String>,
    peers: Mutex<HashMap<PeerId, Arc<Peer>>>,
    next_peer_id: AtomicU64,
    orphans: Mutex<HashMap<String, Value>>,
    running: AtomicBool,
    accept_handle: Mutex<Option<thread::JoinHandle<()>>>,
}

/// P2P node. Cheap to clone: clones share the same peers, orphans and
/// running flag (the inner state lives behind one `Arc`).
#[derive(Clone)]
pub struct P2PNode {
    inner: Arc<Inner>,
}

fn send_line(sock: &TcpStream, obj: &Value) -> bool {
    // serde_json serialises Value maps with sorted keys and compact
    // separators (BTreeMap backing), i.e. Python's canonical form.
    let line = match serde_json::to_string(obj) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut sock = sock;
    sock.write_all(line.as_bytes()).is_ok() && sock.write_all(b"\n").is_ok()
}

fn send_to_peer(peer: &Peer, obj: &Value) -> bool {
    let _guard = peer.send_lock.lock().unwrap_or_else(|e| e.into_inner());
    send_line(&peer.sock, obj)
}

fn conn_loop(node: P2PNode, peer_id: PeerId, mut read_sock: TcpStream) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        if !node.inner.running.load(Ordering::SeqCst) {
            break;
        }
        match read_sock.read(&mut chunk) {
            Ok(0) => break, // peer closed the connection
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_LINE_BYTES {
                    break;
                }
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    // Strip the newline; ignore blank lines (net.py: line.strip()).
                    let line = &line[..line.len() - 1];
                    if line.iter().any(|&b| b != b' ' && b != b'\t' && b != b'\r') {
                        node.handle_message(peer_id, line);
                    }
                }
            }
            // Read timeout (RECV_TIMEOUT): loop back and re-check `running`.
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    node.remove_peer(peer_id);
}

impl P2PNode {
    pub fn new(
        chain: Arc<Mutex<ChainState>>,
        host: &str,
        port: u16,
        peers: Vec<String>,
    ) -> Self {
        P2PNode {
            inner: Arc::new(Inner {
                chain,
                host: host.to_string(),
                port,
                peer_addrs: peers,
                peers: Mutex::new(HashMap::new()),
                next_peer_id: AtomicU64::new(0),
                orphans: Mutex::new(HashMap::new()),
                running: AtomicBool::new(false),
                accept_handle: Mutex::new(None),
            }),
        }
    }

    fn chain_lock(&self) -> MutexGuard<'_, ChainState> {
        self.inner
            .chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn tip_hash(&self) -> Option<String> {
        self.chain_lock().tip_hash()
    }

    // ------------------------------------------------------------ lifecycle
    /// Bind the listener, spawn the accept thread and connect to the
    /// configured peers. A second call while running is a no-op.
    pub fn start(&self) -> std::io::Result<()> {
        if self.inner.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let bind = TcpListener::bind((self.inner.host.as_str(), self.inner.port));
        let listener = match bind {
            Ok(l) => l,
            Err(e) => {
                self.inner.running.store(false, Ordering::SeqCst);
                return Err(e);
            }
        };
        // Non-blocking accept + poll: the accept thread can always
        // observe `running == false` and exit promptly, and `stop()`
        // never has to interrupt a blocked accept() call.
        if let Err(e) = listener.set_nonblocking(true) {
            self.inner.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
        let node = self.clone();
        let handle = thread::Builder::new()
            .name("p2p-accept".to_string())
            .spawn(move || node.accept_loop(listener))?;
        *self
            .inner
            .accept_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        for addr in &self.inner.peer_addrs {
            self.connect_to(addr);
        }
        Ok(())
    }

    /// Rust equivalent of net.py `stop()`: clear the running flag,
    /// shut down every peer socket (conn loops then exit), and join
    /// the accept thread. The listener socket is owned by the accept
    /// thread and drops when it exits.
    pub fn stop(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
        let peers: Vec<Arc<Peer>> = {
            let mut map = self
                .inner
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, p)| p).collect()
        };
        for p in peers {
            let _ = p.sock.shutdown(Shutdown::Both);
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

    pub fn peer_count(&self) -> usize {
        self.inner
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// `addr`: "host:port". Returns true if the TCP connect succeeded.
    pub fn connect_to(&self, addr: &str) -> bool {
        let Some((host, port_str)) = addr.rsplit_once(':') else {
            return false;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        let Ok(mut addrs) = (host, port).to_socket_addrs() else {
            return false;
        };
        let Some(sock_addr) = addrs.next() else {
            return false;
        };
        match TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5)) {
            Ok(sock) => {
                self.register_peer(sock, addr.to_string());
                true
            }
            Err(_) => false,
        }
    }

    // ------------------------------------------------------------ internals
    fn register_peer(&self, sock: TcpStream, addr: String) {
        let _ = sock.set_read_timeout(Some(RECV_TIMEOUT));
        let Ok(read_sock) = sock.try_clone() else {
            return;
        };
        let peer = Arc::new(Peer {
            sock: Arc::new(sock),
            send_lock: Mutex::new(()),
            addr: addr.clone(),
            height: Mutex::new(None),
        });
        let id = self.inner.next_peer_id.fetch_add(1, Ordering::SeqCst);
        self.inner
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&peer));
        let node = self.clone();
        let _ = thread::Builder::new()
            .name(format!("p2p-{}", addr))
            .spawn(move || conn_loop(node, id, read_sock));
        // Handshake: version + inv of our tip (net.py _register_peer).
        let height = self.chain_lock().height();
        send_to_peer(&peer, &json!({"type": "version", "height": height}));
        if let Some(tip) = self.tip_hash() {
            send_to_peer(&peer, &json!({"type": "inv", "hashes": [tip]}));
        }
    }

    fn accept_loop(&self, listener: TcpListener) {
        loop {
            if !self.inner.running.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((sock, addr)) => {
                    self.register_peer(sock, format!("{}:{}", addr.ip(), addr.port()));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL);
                }
                Err(_) => break,
            }
        }
    }

    fn remove_peer(&self, peer_id: PeerId) {
        self.inner
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&peer_id);
    }

    fn peer(&self, peer_id: PeerId) -> Option<Arc<Peer>> {
        self.inner
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer_id)
            .cloned()
    }

    fn send_to_all(&self, obj: &Value, exclude: Option<PeerId>) {
        let peers: Vec<(PeerId, Arc<Peer>)> = {
            let map = self
                .inner
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.iter().map(|(id, p)| (*id, Arc::clone(p))).collect()
        };
        for (id, peer) in peers {
            if Some(id) == exclude {
                continue;
            }
            send_to_peer(&peer, obj);
        }
    }

    fn request_hashes(&self, peer: &Peer, hashes: Vec<String>) {
        if !hashes.is_empty() {
            send_to_peer(peer, &json!({"type": "getdata", "hashes": hashes}));
        }
    }

    // ------------------------------------------------------------ messages
    fn handle_message(&self, peer_id: PeerId, line: &[u8]) {
        let msg: Value = match serde_json::from_slice(line) {
            Ok(v) => v,
            Err(_) => return,
        };
        let Some(msg) = msg.as_object() else {
            return;
        };
        let Some(peer) = self.peer(peer_id) else {
            return;
        };
        let mtype = msg.get("type").and_then(|t| t.as_str());
        match mtype {
            Some("version") => {
                if let Some(h) = msg.get("height").and_then(|v| v.as_u64()) {
                    *peer.height.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                }
                // Advertise our tip so a behind-peer can catch up.
                if let Some(tip) = self.tip_hash() {
                    send_to_peer(&peer, &json!({"type": "inv", "hashes": [tip]}));
                }
            }
            Some("inv") => {
                let hashes: Vec<String> = msg
                    .get("hashes")
                    .and_then(|h| h.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let missing: Vec<String> = {
                    let chain = self.chain_lock();
                    let orphans = self
                        .inner
                        .orphans
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    hashes
                        .into_iter()
                        .filter(|h| !chain.block_by_hash.contains_key(h) && !orphans.contains_key(h))
                        .collect()
                };
                self.request_hashes(&peer, missing);
            }
            Some("getdata") => {
                let hashes: Vec<String> = msg
                    .get("hashes")
                    .and_then(|h| h.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                for h in hashes {
                    let block = {
                        let chain = self.chain_lock();
                        chain.get_block(&Value::String(h.clone()))
                    };
                    let block = match block {
                        Some(b) => Some(b),
                        None => self
                            .inner
                            .orphans
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&h)
                            .cloned(),
                    };
                    if let Some(block) = block {
                        send_to_peer(&peer, &json!({"type": "block", "block": block}));
                    }
                }
            }
            Some("block") => {
                if let Some(block) = msg.get("block").filter(|b| b.is_object()).cloned() {
                    self.handle_block(block, Some(peer_id));
                }
            }
            Some("tx") => {
                if let Some(tx) = msg.get("tx").filter(|t| t.is_object()).cloned() {
                    let (ok, _err, _txid) = self.chain_lock().add_to_mempool(tx.clone());
                    if ok {
                        self.send_to_all(&json!({"type": "tx", "tx": tx}), Some(peer_id));
                    }
                }
            }
            Some("ping") => {
                send_to_peer(&peer, &json!({"type": "pong"}));
            }
            Some("pong") => {}
            // Unknown types are ignored.
            _ => {}
        }
    }

    // ------------------------------------------------------------ block intake
    /// Validate and apply an incoming block, handling forks.
    /// Returns (accepted_or_reorged, error).
    pub fn handle_block(&self, block: Value, from: Option<PeerId>) -> (bool, Option<String>) {
        let bhash = match block_hash(&block) {
            Ok(h) => h,
            Err(e) => return (false, Some(format!("unhashable block: {}", e))),
        };
        {
            let chain = self.chain_lock();
            if chain.block_by_hash.contains_key(&bhash) {
                return (false, Some("already have block".to_string()));
            }
        }
        // Fast path: extends our tip.
        let tip = self.tip_hash();
        let prev = block
            .get("prev_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if tip.is_some() && tip.as_deref() == Some(prev) {
            let (ok, err) = self.chain_lock().add_block(block.clone());
            if ok {
                self.send_to_all(&json!({"type": "block", "block": block}), from);
                self.send_to_all(&json!({"type": "inv", "hashes": [bhash]}), from);
                // A block we were waiting on may unblock stored orphans.
                self.drain_orphans(from);
            }
            return (ok, err);
        }
        // Fork / orphan path: store, ask for the parent, try to assemble.
        self.inner
            .orphans
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(bhash.clone(), block.clone());
        if let Some(parent) = block
            .get("prev_hash")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let in_chain = self.chain_lock().block_by_hash.contains_key(parent);
            let is_orphan = self
                .inner
                .orphans
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(parent);
            if !in_chain && !is_orphan {
                // Request the parent from all peers; when it arrives the
                // assembly below runs again.
                self.send_to_all(&json!({"type": "getdata", "hashes": [parent]}), None);
                return (false, Some("orphan block stored, parent requested".to_string()));
            }
        }
        self.try_assemble(&bhash, from)
    }

    fn drain_orphans(&self, from: Option<PeerId>) {
        // After the tip advances, repeatedly try to assemble any
        // orphan that now builds directly on the tip.
        loop {
            let tip = self.tip_hash();
            let nxt = {
                let orphans = self
                    .inner
                    .orphans
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                orphans
                    .iter()
                    .find(|(_, b)| {
                        b.get("prev_hash").and_then(|v| v.as_str()) == tip.as_deref()
                    })
                    .map(|(h, _)| h.clone())
            };
            match nxt {
                None => return,
                Some(h) => {
                    let (ok, _err) = self.try_assemble(&h, from);
                    if !ok {
                        return;
                    }
                }
            }
        }
    }

    fn try_assemble(&self, tip_hash: &str, from: Option<PeerId>) -> (bool, Option<String>) {
        // Walk back from an orphan tip through orphans + our chain to
        // a common ancestor; if the assembled chain is longer and valid,
        // reorg to it.
        let orphans = {
            self.inner
                .orphans
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        };
        let mut fork_blocks: Vec<Value> = Vec::new();
        let mut cur_hash = tip_hash.to_string();
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            let in_chain = self
                .chain_lock()
                .block_by_hash
                .contains_key(&cur_hash);
            if in_chain {
                break;
            }
            // Deviation from net.py: stop on a repeated hash instead of
            // looping forever on a crafted orphan cycle.
            if !seen.insert(cur_hash.clone()) {
                return (
                    false,
                    Some("fork assembly incomplete (orphan cycle)".to_string()),
                );
            }
            let Some(block) = orphans.get(&cur_hash) else {
                return (
                    false,
                    Some("fork assembly incomplete (missing block)".to_string()),
                );
            };
            let block = block.clone();
            let Some(prev) = block
                .get("prev_hash")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
            else {
                return (false, Some("fork block has no prev_hash".to_string()));
            };
            fork_blocks.push(block);
            cur_hash = prev;
        }
        fork_blocks.reverse();
        // Extend FORWARD through orphans that build on the triggering
        // block: blocks arrive tip-first over the wire, so orphans
        // above tip_hash are usually already stored by the time the
        // walk-back reaches a known parent. Without this the candidate
        // is only the backward walk, and a fork diverging below our
        // tip can never look longer than our chain (measured M2
        // 2026-12-08: 10-block fork from height 6 never assembled).
        // This is the ratified fix from implementation.md section 9 (d).
        let mut fwd_seen: HashSet<String> = HashSet::new();
        loop {
            let last_hash = match fork_blocks
                .last()
                .and_then(|b| block_hash(b).ok())
            {
                Some(h) => h,
                None => break,
            };
            if !fwd_seen.insert(last_hash.clone()) {
                break;
            }
            let Some(child) = orphans.values().find(|b| {
                b.get("prev_hash").and_then(|v| v.as_str()) == Some(last_hash.as_str())
            }) else {
                break;
            };
            fork_blocks.push(child.clone());
        }
        let (fork_point, chain_len) = {
            let chain = self.chain_lock();
            match chain.block_by_hash.get(&cur_hash) {
                Some(i) => (*i, chain.blocks.len()),
                None => {
                    return (
                        false,
                        Some("fork assembly incomplete (missing block)".to_string()),
                    )
                }
            }
        };
        let prefix: Vec<Value> = {
            let chain = self.chain_lock();
            chain.blocks[..=fork_point].to_vec()
        };
        let mut candidate = prefix;
        candidate.extend(fork_blocks.iter().cloned());
        if candidate.len() <= chain_len {
            return (
                false,
                Some("fork is not longer than current chain".to_string()),
            );
        }
        let (ok, err) = self.chain_lock().reorg_to_chain(candidate);
        if ok {
            {
                let mut orphans = self
                    .inner
                    .orphans
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for b in &fork_blocks {
                    if let Ok(h) = block_hash(b) {
                        orphans.remove(&h);
                    }
                }
            }
            if let Some(last) = fork_blocks.last() {
                self.send_to_all(&json!({"type": "block", "block": last}), from);
            }
            self.drain_orphans(from);
        }
        (ok, err)
    }

    // ------------------------------------------------------------ broadcast
    pub fn broadcast_block(&self, block: &Value) {
        self.send_to_all(&json!({"type": "block", "block": block}), None);
    }

    pub fn broadcast_tx(&self, tx: &Value) {
        self.send_to_all(&json!({"type": "tx", "tx": tx}), None);
    }

    pub fn announce_tip(&self) {
        if let Some(tip) = self.tip_hash() {
            self.send_to_all(&json!({"type": "inv", "hashes": [tip]}), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use crate::miner;
    use crate::params;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    /// Mine the next block on `chain` paying coinbase to `address`
    /// (mirrors test_chain.py `mine_on`, without a fixed timestamp).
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

    fn wait_until(timeout: Duration, cond: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return cond();
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    fn height(chain: &Arc<Mutex<ChainState>>) -> u64 {
        chain.lock().unwrap_or_else(|e| e.into_inner()).height()
    }

    fn tip(chain: &Arc<Mutex<ChainState>>) -> Option<String> {
        chain.lock().unwrap_or_else(|e| e.into_inner()).tip_hash()
    }

    fn balance(chain: &Arc<Mutex<ChainState>>, address: &str) -> u64 {
        chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_balance(address)
    }

    /// Live two-node sync (test_chain.py section 9) followed by the
    /// deep-fork P2P reorg (section 10). Ports are distinct from the
    /// Python suite's so the two suites can run on one machine.
    #[test]
    fn p2p_sync_and_deep_fork_reorg() {
        let (miner_pk, _miner_sk) = crypto::generate_keypair();
        let miner_addr = crypto::address_from_pubkey(&miner_pk).expect("miner address");

        // ---- section 9: A mines 3 blocks, B syncs over the wire ----
        let chain_a = Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None)));
        let chain_b = Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None)));
        for _ in 0..3 {
            let blk = mine_on(&chain_a, &miner_addr);
            let (ok, err) = chain_a
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add_block(blk);
            assert!(ok, "A mines block: {:?}", err);
        }
        assert_eq!(height(&chain_a), 3);

        let p2p_a = P2PNode::new(Arc::clone(&chain_a), "127.0.0.1", 19533, vec![]);
        let p2p_b = P2PNode::new(
            Arc::clone(&chain_b),
            "127.0.0.1",
            19534,
            vec!["127.0.0.1:19533".to_string()],
        );
        p2p_a.start().expect("A binds 19533");
        p2p_b.start().expect("B binds 19534");
        let synced = wait_until(Duration::from_secs(15), || height(&chain_b) >= 3);
        assert!(synced, "B synced to height 3 (got {})", height(&chain_b));
        assert_eq!(tip(&chain_b), tip(&chain_a), "B tip matches A");
        assert_eq!(
            balance(&chain_b, &miner_addr),
            balance(&chain_a, &miner_addr),
            "B balances match A"
        );
        assert!(p2p_b.peer_count() >= 1, "peers connected");
        p2p_a.stop();
        p2p_b.stop();

        // ---- section 10: deep-fork reorg over the wire ----
        // Fresh P2P instances on the same (synced, height-3) chains.
        let p2p_a10 = P2PNode::new(Arc::clone(&chain_a), "127.0.0.1", 19553, vec![]);
        let p2p_b10 = P2PNode::new(
            Arc::clone(&chain_b),
            "127.0.0.1",
            19554,
            vec!["127.0.0.1:19553".to_string()],
        );
        p2p_a10.start().expect("A binds 19553");
        p2p_b10.start().expect("B binds 19554");
        assert!(
            wait_until(Duration::from_secs(15), || p2p_b10.peer_count() >= 1),
            "A and B peered"
        );
        assert_eq!(height(&chain_a), 3);
        assert_eq!(height(&chain_b), 3);
        assert_eq!(tip(&chain_a), tip(&chain_b), "still synced before fork");

        // Disconnect B, then fork B from the DEEP ancestor at height 1.
        p2p_b10.stop();
        let fork_chain = Arc::new(Mutex::new(ChainState::new(params::TESTNET.clone(), None)));
        let block1 = {
            let c = chain_b.lock().unwrap_or_else(|e| e.into_inner());
            c.blocks[1].clone()
        };
        {
            let (ok, err) = fork_chain
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add_block(block1);
            assert!(ok, "fork chain takes block 1: {:?}", err);
        }
        let (fork_pk, _fork_sk) = crypto::generate_keypair();
        let fork_addr = crypto::address_from_pubkey(&fork_pk).expect("fork address");
        let mut fork_blocks = Vec::new();
        for _ in 0..4 {
            let blk = mine_on(&fork_chain, &fork_addr);
            let (ok, err) = fork_chain
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add_block(blk.clone());
            assert!(ok, "fork mines block: {:?}", err);
            fork_blocks.push(blk);
        }
        let candidate = {
            let c = chain_b.lock().unwrap_or_else(|e| e.into_inner());
            let mut cand = c.blocks[..2].to_vec();
            cand.extend(fork_blocks.iter().cloned());
            cand
        };
        let (ok, err) = chain_b
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reorg_to_chain(candidate);
        assert!(ok, "B reorgs to its own 6-block fork: {:?}", err);
        assert_eq!(height(&chain_b), 5, "B height 5 on the fork");

        // Restart B's P2P on a FRESH port (19555, not 19454/19554):
        // stop() closes the old listener, but its accept loop can still
        // be inside a poll cycle, so an immediate rebind of the old
        // port can fail EADDRINUSE. A fresh port avoids that race.
        let p2p_b10 = P2PNode::new(
            Arc::clone(&chain_b),
            "127.0.0.1",
            19555,
            vec!["127.0.0.1:19553".to_string()],
        );
        p2p_b10.start().expect("B binds 19555");
        let adopted = wait_until(Duration::from_secs(15), || {
            height(&chain_a) == 5 && tip(&chain_a) == tip(&chain_b)
        });
        assert!(
            adopted,
            "A adopts the fork (height {}, tip {:?} vs {:?})",
            height(&chain_a),
            tip(&chain_a),
            tip(&chain_b)
        );
        assert_eq!(tip(&chain_a), tip(&chain_b), "A tip matches B tip");
        assert_eq!(
            balance(&chain_a, &miner_addr),
            5_000_000_000,
            "original miner keeps only height-1's 50 EPOCH"
        );
        assert_eq!(
            balance(&chain_a, &fork_addr),
            20_000_000_000,
            "fork miner has 4x50 EPOCH"
        );
        assert_eq!(
            balance(&chain_b, &miner_addr),
            5_000_000_000,
            "orphaned A blocks' rewards are gone on B too"
        );

        p2p_a10.stop();
        p2p_b10.stop();
    }
}
