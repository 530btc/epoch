"""P2P over TCP, newline-delimited JSON (docs/implementation.md section 6).

Messages (each one JSON object, one per line):
  version {"type": "version", "height": <int>}
  inv     {"type": "inv", "hashes": [<block hash>, ...]}
  getdata {"type": "getdata", "hashes": [<block hash>, ...]}
  block   {"type": "block", "block": <block dict>}
  tx      {"type": "tx", "tx": <tx dict>}
  ping    {"type": "ping"}
  pong    {"type": "pong"}

Behaviour:
  - On connect (in or out) we send our version; on receiving a higher
    version height we send an inv of our tip and request nothing yet --
    the peer advertises its tip via inv, we request what we lack.
  - inv: for each unknown hash, send getdata.
  - getdata: reply with the requested blocks we have (by hash).
  - block: if it extends our tip, add it (validates via ChainState).
    If it forks (prev_hash is an earlier block of ours, or an orphan
    we already hold), store it as an orphan, request its parent, and
    try to assemble a full candidate chain and reorg to it if longer
    and valid. If its parent is unknown, request the parent via
    getdata (hashes are block hashes; a peer that has the parent
    answers with the block).
  - tx: add to mempool if valid; rebroadcast to other peers.
  - Blocks are also rebroadcast to peers (except the sender) on
    acceptance, so the network converges without a separate inv round
    trip for the common case; inv is still sent on version handshake.

Threading: one listener thread + one thread per connection, all
daemon threads. Sockets have short timeouts so stop() is prompt.
This is a testnet reference implementation, not a production P2P
stack: no peer scoring / banning, no encryption, no auth.
"""

from __future__ import annotations

import json
import socket
import threading
import time

from .types import block_hash, compute_txid

RECV_TIMEOUT = 5.0


def _send_line(sock: socket.socket, obj: dict) -> bool:
    try:
        sock.sendall((json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
        return True
    except (OSError, ValueError):
        return False


class P2PNode:
    def __init__(self, chain, host: str = "0.0.0.0", port: int = 19333,
                 peers: list | None = None):
        self.chain = chain
        self.host = host
        self.port = int(port)
        self.peer_addrs = list(peers or [])  # ["host:port", ...]
        self._peers: dict = {}  # id(sock) -> {"sock", "addr", "height"}
        self._peers_lock = threading.Lock()
        self._orphans: dict = {}  # block hash -> block
        self._orphans_lock = threading.Lock()
        self._server_sock: socket.socket | None = None
        self._running = False
        self._threads: list = []

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(16)
        self._server_sock.settimeout(1.0)
        t = threading.Thread(target=self._accept_loop, daemon=True, name="p2p-accept")
        t.start()
        self._threads.append(t)
        for addr in self.peer_addrs:
            self.connect_to(addr)

    def stop(self) -> None:
        self._running = False
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
        with self._peers_lock:
            peers = list(self._peers.values())
            self._peers.clear()
        for p in peers:
            try:
                p["sock"].close()
            except OSError:
                pass

    def peer_count(self) -> int:
        with self._peers_lock:
            return len(self._peers)

    def connect_to(self, addr: str) -> bool:
        """addr: 'host:port'. Returns True if the TCP connect succeeded."""
        try:
            host, port = addr.rsplit(":", 1)
            sock = socket.create_connection((host, int(port)), timeout=5.0)
        except (OSError, ValueError):
            return False
        self._register_peer(sock, addr)
        return True

    # ------------------------------------------------------------ internals
    def _register_peer(self, sock: socket.socket, addr: str) -> None:
        sock.settimeout(RECV_TIMEOUT)
        with self._peers_lock:
            self._peers[id(sock)] = {"sock": sock, "addr": addr, "height": None}
        t = threading.Thread(target=self._conn_loop, args=(sock,), daemon=True,
                             name=f"p2p-{addr}")
        t.start()
        self._threads.append(t)
        _send_line(sock, {"type": "version", "height": self.chain.height})
        # Advertise our tip so the peer can request it if it is behind.
        tip = self.chain.tip_hash
        if tip:
            _send_line(sock, {"type": "inv", "hashes": [tip]})

    def _accept_loop(self) -> None:
        while self._running:
            try:
                sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._register_peer(sock, f"{addr[0]}:{addr[1]}")

    def _conn_loop(self, sock: socket.socket) -> None:
        buf = b""
        try:
            while self._running:
                try:
                    data = sock.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self._handle_message(sock, line)
        finally:
            with self._peers_lock:
                self._peers.pop(id(sock), None)
            try:
                sock.close()
            except OSError:
                pass

    def _send_to_all(self, obj: dict, exclude_sock=None) -> None:
        with self._peers_lock:
            peers = list(self._peers.values())
        for p in peers:
            if p["sock"] is exclude_sock:
                continue
            _send_line(p["sock"], obj)

    def _request_hashes(self, sock, hashes: list) -> None:
        if hashes:
            _send_line(sock, {"type": "getdata", "hashes": list(hashes)})

    # ------------------------------------------------------------ messages
    def _handle_message(self, sock: socket.socket, line: bytes) -> None:
        try:
            msg = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return
        if not isinstance(msg, dict):
            return
        mtype = msg.get("type")
        if mtype == "version":
            with self._peers_lock:
                peer = self._peers.get(id(sock))
                if peer is not None:
                    peer["height"] = msg.get("height")
            # If the peer is ahead, advertise our tip; it will inv us
            # its tip in return (it already did on connect). Also send
            # our tip inv so a behind-peer can catch up.
            tip = self.chain.tip_hash
            if tip:
                _send_line(sock, {"type": "inv", "hashes": [tip]})
        elif mtype == "inv":
            hashes = msg.get("hashes") or []
            missing = [h for h in hashes
                       if h not in self.chain.block_by_hash and h not in self._orphans]
            # Also request the parent chain if the advertised tip is
            # unknown: getdata for the tip pulls the block; its parent
            # is then requested when the block arrives as an orphan.
            self._request_hashes(sock, missing)
        elif mtype == "getdata":
            for h in msg.get("hashes") or []:
                block = self.chain.get_block(h)
                if block is not None:
                    _send_line(sock, {"type": "block", "block": block})
                else:
                    with self._orphans_lock:
                        orphan = self._orphans.get(h)
                    if orphan is not None:
                        _send_line(sock, {"type": "block", "block": orphan})
        elif mtype == "block":
            block = msg.get("block")
            if isinstance(block, dict):
                self.handle_block(block, from_sock=sock)
        elif mtype == "tx":
            tx = msg.get("tx")
            if isinstance(tx, dict):
                ok, _err, _txid = self.chain.add_to_mempool(tx)
                if ok:
                    self._send_to_all({"type": "tx", "tx": tx}, exclude_sock=sock)
        elif mtype == "ping":
            _send_line(sock, {"type": "pong"})
        elif mtype == "pong":
            pass
        # Unknown types are ignored.

    # ------------------------------------------------------------ block intake
    def handle_block(self, block: dict, from_sock=None) -> tuple[bool, str | None]:
        """Validate and apply an incoming block, handling forks.
        Returns (accepted_or_reorged, error)."""
        try:
            bhash = block_hash(block)
        except Exception as exc:
            return False, f"unhashable block: {exc}"
        if bhash in self.chain.block_by_hash:
            return False, "already have block"
        # Fast path: extends our tip.
        if self.chain.tip_hash is not None and block.get("prev_hash") == self.chain.tip_hash:
            ok, err = self.chain.add_block(block)
            if ok:
                self._send_to_all({"type": "block", "block": block}, exclude_sock=from_sock)
                self._send_to_all({"type": "inv", "hashes": [bhash]}, exclude_sock=from_sock)
                # A block we were waiting on may unblock stored orphans.
                self._drain_orphans(from_sock)
            return ok, err
        # Fork / orphan path: store, ask for the parent, try to assemble.
        with self._orphans_lock:
            self._orphans[bhash] = block
        parent = block.get("prev_hash")
        with self._orphans_lock:
            parent_is_orphan = parent in self._orphans
        if parent and parent not in self.chain.block_by_hash and not parent_is_orphan:
            # Request the parent from all peers; when it arrives the
            # assembly below runs again.
            self._send_to_all({"type": "getdata", "hashes": [parent]})
            return False, "orphan block stored, parent requested"
        return self._try_assemble(bhash, from_sock)

    def _drain_orphans(self, from_sock=None) -> None:
        """After the tip advances, repeatedly try to assemble any
        orphan that now builds directly on the tip."""
        while True:
            tip = self.chain.tip_hash
            with self._orphans_lock:
                nxt = next((h for h, b in self._orphans.items()
                            if b.get("prev_hash") == tip), None)
            if nxt is None:
                return
            ok, _err = self._try_assemble(nxt, from_sock)
            if not ok:
                return

    def _try_assemble(self, tip_hash: str, from_sock=None) -> tuple[bool, str | None]:
        """Walk back from an orphan tip through orphans + our chain to
        a common ancestor; if the assembled chain is longer and valid,
        reorg to it."""
        with self._orphans_lock:
            orphans = dict(self._orphans)
        fork_blocks: list = []
        cur_hash = tip_hash
        while cur_hash not in self.chain.block_by_hash:
            block = orphans.get(cur_hash)
            if block is None:
                return False, "fork assembly incomplete (missing block)"
            fork_blocks.append(block)
            cur_hash = block.get("prev_hash")
            if cur_hash is None:
                return False, "fork block has no prev_hash"
        fork_blocks.reverse()
        # Extend FORWARD through orphans that build on the triggering
        # block: blocks arrive tip-first over the wire, so orphans
        # above tip_hash are usually already stored by the time the
        # walk-back reaches a known parent. Without this the candidate
        # is only the backward walk, and a fork diverging below our
        # tip can never look longer than our chain (measured M2
        # 2026-12-08: 10-block fork from height 6 never assembled).
        while True:
            last_hash = block_hash(fork_blocks[-1])
            child = next((b for b in orphans.values()
                          if b.get("prev_hash") == last_hash), None)
            if child is None:
                break
            fork_blocks.append(child)
        fork_point = self.chain.block_by_hash[cur_hash]  # height of common ancestor
        candidate = list(self.chain.blocks[: fork_point + 1]) + fork_blocks
        if len(candidate) <= len(self.chain.blocks):
            return False, "fork is not longer than current chain"
        ok, err = self.chain.reorg_to_chain(candidate)
        if ok:
            with self._orphans_lock:
                for b in fork_blocks:
                    self._orphans.pop(block_hash(b), None)
            self._send_to_all({"type": "block", "block": fork_blocks[-1]},
                              exclude_sock=from_sock)
            self._drain_orphans(from_sock)
        return ok, err

    # ------------------------------------------------------------ broadcast
    def broadcast_block(self, block: dict) -> None:
        self._send_to_all({"type": "block", "block": block})

    def broadcast_tx(self, tx: dict) -> None:
        self._send_to_all({"type": "tx", "tx": tx})

    def announce_tip(self) -> None:
        tip = self.chain.tip_hash
        if tip:
            self._send_to_all({"type": "inv", "hashes": [tip]})


if __name__ == "__main__":
    print("epochcore.net: P2PNode(chain, host, port, peers). Run src/test_chain.py for tests.")
