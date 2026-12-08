"""Full self-test for epochcore.model + epochcore.miner.

Run:  PYTHONPATH=src ~/workspace/epoch/.venv/bin/python tests/test_model_miner.py

Covers the DONE criteria from the task:
  1. determinism -- same seed+input gives identical output across two
     separate fresh interpreter processes;
  2. different epoch seeds give different weights/outputs;
  3. check_pow accepts a mined block and rejects a tampered nonce;
  4. mining finds a valid block at 12 target bits in < 30 s
     single-threaded, against a mock template;
  5. the miner CLI starts and mines against a mock JSON-RPC server
     (no real node needed).

No network beyond localhost, no real money, testnet only.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO_ROOT, "src")
sys.path.insert(0, SRC)

from epochcore.miner import (  # noqa: E402
    build_coinbase,
    canonical_json,
    check_pow,
    derive_model,
    epoch_seed,
    merkle_root,
    mine_block,
    mine_forever,
    puzzle_digest,
    txid,
)
from epochcore.model import model_forward  # noqa: E402

VENV_PYTHON = os.path.join(REPO_ROOT, ".venv", "bin", "python")
PY = VENV_PYTHON if os.path.exists(VENV_PYTHON) else sys.executable
GENESIS_SEED = hashlib.sha256(b"epoch-0-genesis").digest()
ADDRESS = "ep1testminer00000000000000000000000000000000"


def mock_template(height=1, target_bits=12):
    return {
        "height": height,
        "prev_hash": "00" * 32,
        "timestamp": 1796000000,
        "target_bits": target_bits,
        "txs": [],
        "coinbase_value": 5_000_000_000,
        "model_seed": GENESIS_SEED.hex(),
    }


class TestModel(unittest.TestCase):
    def test_determinism_same_process(self):
        m1 = derive_model(GENESIS_SEED)
        m2 = derive_model(GENESIS_SEED)
        self.assertEqual(m1, m2)
        inp = bytes(range(16))
        self.assertEqual(model_forward(m1, inp), model_forward(m2, inp))

    def test_two_process_determinism(self):
        """Same seed+input in two FRESH interpreters -> identical output."""
        snippet = (
            "import hashlib, sys; sys.path.insert(0, sys.argv[1]);"
            "from epochcore.model import derive_model, model_forward;"
            "seed = hashlib.sha256(b'epoch-0-genesis').digest();"
            "m = derive_model(seed);"
            "print(m.W1[0][:4], m.b1, m.W2[0][:4], m.b2);"
            "print(model_forward(m, bytes(range(16))).hex());"
            "print(model_forward(m, bytes([255]*16)).hex())"
        )
        env = dict(os.environ, PYTHONPATH=SRC)
        outs = []
        for _ in range(2):
            proc = subprocess.run(
                [PY, "-c", snippet, SRC],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            outs.append(proc.stdout)
        self.assertEqual(outs[0], outs[1])
        # And it matches this process.
        m = derive_model(GENESIS_SEED)
        self.assertIn(model_forward(m, bytes(range(16))).hex(), outs[0])

    def test_different_epoch_seeds_differ(self):
        m0 = derive_model(epoch_seed(b"\x00" * 32, 0))
        m1 = derive_model(epoch_seed(b"\x01" * 32, 1))
        self.assertNotEqual(m0, m1)
        inp = bytes(range(16))
        self.assertNotEqual(model_forward(m0, inp), model_forward(m1, inp))

    def test_forward_shape_and_range(self):
        m = derive_model(GENESIS_SEED)
        out = model_forward(m, bytes(range(16)))
        self.assertEqual(len(out), 8)
        with self.assertRaises(ValueError):
            model_forward(m, b"\x00" * 15)

    def test_epoch_seed_rule(self):
        self.assertEqual(epoch_seed(b"\xab" * 32, 0),
                         hashlib.sha256(b"\xab" * 32).digest())
        self.assertEqual(epoch_seed(b"\xab" * 32, 3),
                         hashlib.sha256(b"\xab" * 32).digest())

    def test_puzzle_digest_nonce_sensitive(self):
        m = derive_model(GENESIS_SEED)
        d0 = puzzle_digest("00" * 32, "11" * 32, 1796000000, 0, m)
        d1 = puzzle_digest("00" * 32, "11" * 32, 1796000000, 1, m)
        self.assertEqual(len(d0), 64)
        self.assertNotEqual(d0, d1)


class TestMiner(unittest.TestCase):
    def test_merkle_and_txid(self):
        ids = ["%064x" % i for i in range(1, 4)]
        self.assertEqual(merkle_root([ids[0]]), ids[0])
        expect = hashlib.sha256(
            bytes.fromhex(ids[0]) + bytes.fromhex(ids[1])).hexdigest()
        self.assertEqual(merkle_root(ids[:2]), expect)
        # Odd level duplicates the last node.
        level2 = hashlib.sha256(
            bytes.fromhex(ids[2]) + bytes.fromhex(ids[2])).digest()
        expect3 = hashlib.sha256(
            bytes.fromhex(expect) + level2).hexdigest()
        self.assertEqual(merkle_root(ids), expect3)

    def test_mine_12_bits_under_30s(self):
        model = derive_model(GENESIS_SEED)
        t0 = time.time()
        block = mine_block(mock_template(), model, ADDRESS)
        dt = time.time() - t0
        print(f"\n  [INFO] 12-bit mine took {dt:.2f}s nonce={block['nonce']}")
        self.assertIsNotNone(block)
        self.assertLess(dt, 30)
        self.assertTrue(check_pow(block, model))

    def test_check_pow_accepts_mined_rejects_tampered(self):
        model = derive_model(GENESIS_SEED)
        block = mine_block(mock_template(), model, ADDRESS)
        self.assertTrue(check_pow(block, model))
        for tamper in ({"nonce": block["nonce"] + 1},
                       {"timestamp": block["timestamp"] + 1},
                       {"target_bits": 40}):
            self.assertFalse(check_pow({**block, **tamper}, model))

    def test_coinbase_and_merkle(self):
        model = derive_model(GENESIS_SEED)
        block = mine_block(mock_template(), model, ADDRESS)
        self.assertEqual(block["txs"][0],
                         build_coinbase(ADDRESS, 5_000_000_000,
                                        message="height=1"))
        self.assertEqual(block["merkle_root"], txid(block["txs"][0]))

    def test_stop_event(self):
        model = derive_model(GENESIS_SEED)
        stop = threading.Event()
        stop.set()
        self.assertIsNone(
            mine_block(mock_template(target_bits=40), model, ADDRESS,
                       stop_event=stop))


# ---------------------------------------------------------------------------
# Mock JSON-RPC node (in-process HTTP server)
# ---------------------------------------------------------------------------

class MockNode:
    """Minimal getblocktemplate/submitblock server for miner tests.

    Serves one template at a time; each accepted block advances the
    height and chains prev_hash to the accepted block's header hash.
    The model seed is fixed (mock simplification, documented in the
    class docstring) -- the point is to exercise the miner's RPC loop,
    not epoch rotation.
    """

    def __init__(self):
        self.height = 1
        self.prev_hash = "00" * 32
        self.accepted = []  # list of submitted block dicts
        self._lock = threading.Lock()
        self._server = None
        self.url = None

    def _template(self):
        return {
            "height": self.height,
            "prev_hash": self.prev_hash,
            "timestamp": 1796000000 + self.height,
            "target_bits": 12,
            "txs": [],
            "coinbase_value": 5_000_000_000,
            "model_seed": GENESIS_SEED.hex(),
        }

    def start(self):
        node = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                req = json.loads(self.rfile.read(length) or b"{}")
                method = req.get("method")
                result, error = None, None
                with node._lock:
                    if method == "getblocktemplate":
                        result = node._template()
                    elif method == "submitblock":
                        block = req["params"][0]
                        model = derive_model(GENESIS_SEED)
                        if block.get("height") != node.height:
                            error = {"code": -1, "message": "stale height"}
                        elif not check_pow(block, model):
                            error = {"code": -1, "message": "bad PoW"}
                        else:
                            node.accepted.append(block)
                            header = {k: block[k] for k in
                                      ("height", "prev_hash", "timestamp",
                                       "merkle_root", "nonce", "target_bits")}
                            node.prev_hash = hashlib.sha256(
                                canonical_json(header)).hexdigest()
                            node.height += 1
                            result = "accepted"
                    else:
                        error = {"code": -32601, "message": "unknown method"}
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                   "result": result, "error": error}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever,
                         daemon=True).start()
        return self

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()


class TestMinerRpc(unittest.TestCase):
    def test_mine_forever_against_mock_rpc(self):
        node = MockNode().start()
        try:
            t = threading.Thread(target=mine_forever,
                                 args=(node.url, ADDRESS, 1), daemon=True)
            t.start()
            deadline = time.time() + 30
            while time.time() < deadline and len(node.accepted) < 2:
                time.sleep(0.2)
            self.assertGreaterEqual(
                len(node.accepted), 2,
                "miner did not submit 2 valid blocks in 30s")
            for b in node.accepted:
                self.assertTrue(check_pow(b, derive_model(GENESIS_SEED)))
            print(f"\n  [INFO] mock RPC accepted {len(node.accepted)} blocks; "
                  f"heights {[b['height'] for b in node.accepted]}")
        finally:
            node.stop()

    def test_cli_against_mock_rpc(self):
        node = MockNode().start()
        cli = os.path.join(REPO_ROOT, "miner", "epoch-miner")
        proc = None
        try:
            proc = subprocess.Popen(
                [PY, cli, "--rpc-url", node.url, "--address", ADDRESS],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            deadline = time.time() + 30
            while time.time() < deadline and len(node.accepted) < 1:
                time.sleep(0.2)
            self.assertGreaterEqual(
                len(node.accepted), 1,
                "CLI miner submitted no valid block in 30s")
            self.assertTrue(
                check_pow(node.accepted[0], derive_model(GENESIS_SEED)))
            print(f"\n  [INFO] CLI mined height {node.accepted[0]['height']} "
                  f"nonce {node.accepted[0]['nonce']}")
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if proc.stdout is not None:
                    proc.stdout.close()
            node.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
