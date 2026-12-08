"""Local HTTP JSON-RPC (docs/implementation.md section 6).

Bound to 127.0.0.1 ONLY (never 0.0.0.0) -- this interface can submit
blocks and transactions to the local node.

Methods (JSON-RPC 2.0, POST /, params as a list):
  getblockcount            -> int, number of blocks (genesis = 1)
  getbestblockhash         -> str, hex hash of the tip
  getblock [height|hash]   -> block dict, plus an extra "hash" field
  getbalance [address]     -> int, balance in uEPOCH
  listunspent [address]    -> [{"txid", "vout", "amount" (uEPOCH),
                               "address"}], sorted by (txid, vout)
                               (added 2026-12-08 for the wallet worker)
  getblocktemplate [addr?] -> {height, prev_hash, merkle_root, timestamp,
                               target_bits, coinbase_value, txs,
                               coinbase_tx} for the next block. The
                               optional address is the coinbase payee;
                               without it the node's --mine-to address
                               is used, else the genesis address.
  submitblock [block]      -> {"accepted": bool, "error": str|null}
  sendrawtransaction [tx]  -> txid (hex) on success; JSON-RPC error if
                               the tx is invalid
  getrawmempool            -> [txid, ...] (extra, convenience)

Errors follow JSON-RPC 2.0: {"jsonrpc": "2.0", "error": {"code": -32602,
"message": ...}, "id": ...}. Unknown method -> -32601.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .types import block_hash, compute_txid


class RPCError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class RPCServer:
    def __init__(self, chain, p2p_node=None, host: str = "127.0.0.1", port: int = 19332):
        if host != "127.0.0.1":
            raise ValueError("RPC must bind to 127.0.0.1 only")
        self.chain = chain
        self.p2p_node = p2p_node
        self.host = host
        self.port = int(port)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ dispatch
    def dispatch(self, method: str, params):
        params = params if isinstance(params, list) else ([params] if params is not None else [])
        if method == "getblockcount":
            return len(self.chain.blocks)
        if method == "getbestblockhash":
            return self.chain.tip_hash
        if method == "getblock":
            if not params:
                raise RPCError(-32602, "getblock requires a height or hash")
            block = self.chain.get_block(params[0])
            if block is None:
                raise RPCError(-32602, f"block not found: {params[0]}")
            out = dict(block)
            out["hash"] = block_hash(block)
            return out
        if method == "getbalance":
            if not params:
                raise RPCError(-32602, "getbalance requires an address")
            return self.chain.get_balance(params[0])
        if method == "listunspent":
            if not params:
                raise RPCError(-32602, "listunspent requires an address")
            return self.chain.list_unspent(params[0])
        if method == "getblocktemplate":
            address = None
            if params:
                if isinstance(params[0], dict):
                    address = params[0].get("address") or params[0].get("miner_address")
                else:
                    address = params[0]
            return self.chain.getblocktemplate(address)
        if method == "submitblock":
            if not params or not isinstance(params[0], dict):
                raise RPCError(-32602, "submitblock requires a block object")
            block = params[0]
            if block_hash(block) in self.chain.block_by_hash:
                return {"accepted": False, "error": "already have block"}
            ok, err = self.chain.add_block(block)
            if ok and self.p2p_node is not None:
                self.p2p_node.broadcast_block(block)
            return {"accepted": ok, "error": err}
        if method == "sendrawtransaction":
            if not params or not isinstance(params[0], dict):
                raise RPCError(-32602, "sendrawtransaction requires a tx object")
            tx = params[0]
            ok, err, txid = self.chain.add_to_mempool(tx)
            if not ok:
                raise RPCError(-32602, f"invalid tx: {err}")
            if self.p2p_node is not None:
                self.p2p_node.broadcast_tx(tx)
            return txid
        if method == "getrawmempool":
            return sorted(self.chain.mempool)
        raise RPCError(-32601, f"unknown method: {method}")

    # ------------------------------------------------------------ HTTP
    def start(self) -> None:
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # keep stdout clean
                pass

            def _reply(self, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    req = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    return self._reply({"jsonrpc": "2.0", "error": {"code": -32700, "message": "parse error"}, "id": None})
                req_id = req.get("id")
                try:
                    result = server.dispatch(req.get("method"), req.get("params"))
                    self._reply({"jsonrpc": "2.0", "result": result, "id": req_id})
                except RPCError as exc:
                    self._reply({"jsonrpc": "2.0", "error": {"code": exc.code, "message": exc.message}, "id": req_id})
                except Exception as exc:  # never leak a stack trace over RPC
                    self._reply({"jsonrpc": "2.0", "error": {"code": -32603, "message": f"internal error: {exc}"}, "id": req_id})

            def do_GET(self):
                self._reply({"jsonrpc": "2.0", "result": {"node": "epoch", "methods": [
                    "getblockcount", "getbestblockhash", "getblock", "getbalance",
                    "listunspent",
                    "getblocktemplate", "submitblock", "sendrawtransaction",
                    "getrawmempool"]}, "id": None})

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True,
                                        name="rpc-server")
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


if __name__ == "__main__":
    print("epochcore.rpc: RPCServer(chain, p2p_node, host='127.0.0.1', port=19332). Run src/test_chain.py for tests.")
