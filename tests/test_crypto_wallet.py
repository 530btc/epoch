"""End-to-end tests for epochcore.crypto, epochcore.wallet and the
epoch-wallet CLI — all against a mock RPC server (no node required).

Run:
    ~/workspace/epoch/.venv/bin/python -m unittest discover -s tests -v
    (from ~/workspace/epoch, or with PYTHONPATH=~/workspace/epoch/src)

The mock RPC implements getbalance / listunspent / sendrawtransaction and
validates submitted transactions server-side the way a node must under
docs/implementation.md §4: recompute the txid from the unsigned skeleton,
check each input's pubkey derives to the UTXO's address, and verify each
ML-DSA signature over the raw txid bytes.
"""

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from epochcore import crypto, wallet  # noqa: E402

PROJECT_DIR = Path(__file__).resolve().parent.parent
CLI = PROJECT_DIR / "wallet" / "epoch-wallet"
VENV_PYTHON = PROJECT_DIR / ".venv" / "bin" / "python"


class MockRPC:
    """In-process mock node. ``utxos`` is a list of dicts
    {txid, vout, amount (uEPOCH), address}."""

    def __init__(self, utxos):
        self.utxos = [dict(u) for u in utxos]
        self.accepted = []
        handler = self._make_handler()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def _make_handler(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(
                    int(self.headers.get("Content-Length", 0))))
                method, params = req.get("method"), req.get("params", [])
                if method == "getbalance":
                    result = sum(u["amount"] for u in outer.utxos
                                 if u["address"] == params[0])
                elif method == "listunspent":
                    result = [dict(u) for u in outer.utxos
                              if u["address"] == params[0]]
                elif method == "sendrawtransaction":
                    tx = params[0]
                    txid = wallet.compute_txid(tx)
                    spent = 0
                    for inp in tx["inputs"]:
                        match = [u for u in outer.utxos
                                 if u["txid"] == inp["txid"]
                                 and u["vout"] == inp["vout"]]
                        assert match, f"input not in UTXO set: {inp}"
                        assert crypto.address_from_pubkey(
                            bytes.fromhex(inp["pubkey"])) == match[0]["address"]
                        assert crypto.verify(bytes.fromhex(inp["pubkey"]),
                                             bytes.fromhex(txid),
                                             bytes.fromhex(inp["sig"]))
                        spent += match[0]["amount"]
                    assert spent == sum(o["amount"] for o in tx["outputs"]), \
                        "fee must be 0 in this wallet's txs"
                    outer.accepted.append(tx)
                    result = txid
                else:
                    self._reply({"jsonrpc": "2.0", "id": req.get("id"),
                                 "error": {"code": -32601,
                                           "message": "unknown method"}})
                    return
                self._reply({"jsonrpc": "2.0", "id": req.get("id"),
                             "result": result})

            def _reply(self, obj):
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


def make_funded_wallet(tmpdir, amount_u=10_000_000_000):
    """Create a wallet in tmpdir and return (wallet_dict, utxo funding it)."""
    w = wallet.new_wallet(tmpdir)
    utxo = {"txid": hashlib.sha256(b"mock-coinbase").hexdigest(),
            "vout": 0, "amount": amount_u, "address": w["address"]}
    return w, utxo


class TestCrypto(unittest.TestCase):
    def test_round_trip_and_tamper(self):
        pk, sk = crypto.generate_keypair()
        self.assertEqual((len(pk), len(sk)), (1952, 4032))
        sig = crypto.sign(sk, b"hello epoch")
        self.assertEqual(len(sig), 3309)
        self.assertTrue(crypto.verify(pk, b"hello epoch", sig))
        self.assertFalse(crypto.verify(pk, b"hello epocX", sig))
        self.assertFalse(crypto.verify(pk, b"hello epoch", sig[:-1] + b"\x00"))

    def test_verify_never_raises(self):
        pk, sk = crypto.generate_keypair()
        sig = crypto.sign(sk, b"m")
        for args in [(b"x", b"m", sig), (pk, b"m", b"x"), (None, b"m", sig),
                     (pk, "m", sig), (pk, b"m", None)]:
            self.assertIs(crypto.verify(*args), False)

    def test_address_formula(self):
        pk, _ = crypto.generate_keypair()
        import base64
        expected = "ep1" + base64.b32encode(
            hashlib.sha256(pk).digest()[:20]).decode().lower().rstrip("=")
        addr = crypto.address_from_pubkey(pk)
        self.assertEqual(addr, expected)
        self.assertEqual(len(addr), 35)
        self.assertTrue(addr.startswith("ep1"))
        self.assertEqual(addr, crypto.address_from_pubkey(pk))  # deterministic

    def test_keypair_hex_round_trip(self):
        pk, sk = crypto.generate_keypair()
        pk2, sk2 = crypto.keypair_from_hex(*crypto.keypair_to_hex(pk, sk))
        self.assertEqual((pk2, sk2), (pk, sk))
        with self.assertRaises(ValueError):
            crypto.keypair_from_hex("00", "00")


class TestWallet(unittest.TestCase):
    def test_keystore_round_trip_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = wallet.new_wallet(tmp)
            path = Path(tmp) / wallet.WALLET_FILENAME
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            loaded = wallet.load_wallet(tmp)
            self.assertEqual(loaded["address"], w["address"])
            self.assertEqual(loaded["seckey"], w["seckey"])
            with self.assertRaises(FileExistsError):
                wallet.new_wallet(tmp)

    def test_build_and_send_against_mock(self):
        with tempfile.TemporaryDirectory() as tmp:
            w, utxo = make_funded_wallet(tmp)
            recipient, _ = crypto.generate_keypair()
            recipient_addr = crypto.address_from_pubkey(recipient)
            rpc = MockRPC([utxo])
            try:
                self.assertEqual(wallet.get_balance(rpc.url, w["address"]),
                                 10_000_000_000)
                tx = wallet.build_tx(rpc.url, w["address"], recipient_addr,
                                     3_000_000_000, w["seckey"], w["pubkey"])
                self.assertEqual(tx["outputs"], [
                    {"address": recipient_addr, "amount": 3_000_000_000},
                    {"address": w["address"], "amount": 7_000_000_000}])
                txid = wallet.compute_txid(tx)
                self.assertEqual(wallet.send_tx(rpc.url, tx), txid)
                self.assertEqual(len(rpc.accepted), 1)
                with self.assertRaises(ValueError):
                    wallet.build_tx(rpc.url, w["address"], recipient_addr,
                                    10_000_000_001, w["seckey"], w["pubkey"])
            finally:
                rpc.close()

    def test_exact_amount_has_no_change_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            w, utxo = make_funded_wallet(tmp)
            recipient, _ = crypto.generate_keypair()
            rpc = MockRPC([utxo])
            try:
                tx = wallet.build_tx(rpc.url, w["address"],
                                     crypto.address_from_pubkey(recipient),
                                     10_000_000_000, w["seckey"], w["pubkey"])
                self.assertEqual(len(tx["outputs"]), 1)  # no change output
                self.assertEqual(wallet.send_tx(rpc.url, tx),
                                 wallet.compute_txid(tx))
            finally:
                rpc.close()

    def test_build_tx_largest_first_skips_zero_utxos(self):
        """UTXO selection: zero-value UTXOs are never selected; largest
        first, so a spend on a chain littered with zero-value coinbases
        stays to a few inputs (implementation.md §9 item (e))."""
        with tempfile.TemporaryDirectory() as tmp:
            w = wallet.new_wallet(tmp)
            recipient, _ = crypto.generate_keypair()
            recipient_addr = crypto.address_from_pubkey(recipient)
            E = 100_000_000  # 1 EPOCH in uEPOCH
            # [0, 1, 5, 50, 50] EPOCH, as after the reward hits 0.
            utxos = [
                {"txid": hashlib.sha256(f"utxo-{i}".encode()).hexdigest(),
                 "vout": 0, "amount": amt * E, "address": w["address"]}
                for i, amt in enumerate([0, 1, 5, 50, 50])
            ]
            rpc = MockRPC(utxos)
            try:
                # Send 10 EPOCH: exactly one 50-EPOCH input, never a zero.
                tx = wallet.build_tx(rpc.url, w["address"], recipient_addr,
                                     10 * E, w["seckey"], w["pubkey"])
                self.assertEqual(len(tx["inputs"]), 1)
                self.assertEqual(tx["inputs"][0]["txid"], utxos[3]["txid"])
                self.assertEqual(tx["outputs"], [
                    {"address": recipient_addr, "amount": 10 * E},
                    {"address": w["address"], "amount": 40 * E}])
                self.assertEqual(wallet.send_tx(rpc.url, tx),
                                 wallet.compute_txid(tx))

                # Send 60 EPOCH: needs two inputs -> the two largest.
                tx2 = wallet.build_tx(rpc.url, w["address"], recipient_addr,
                                      60 * E, w["seckey"], w["pubkey"])
                self.assertEqual(len(tx2["inputs"]), 2)
                self.assertEqual(
                    {i["txid"] for i in tx2["inputs"]},
                    {utxos[3]["txid"], utxos[4]["txid"]})
                self.assertEqual(tx2["outputs"], [
                    {"address": recipient_addr, "amount": 60 * E},
                    {"address": w["address"], "amount": 40 * E}])

                # Zero-value UTXOs alone are not spendable funds.
                zero_only = MockRPC([utxos[0]])
                try:
                    with self.assertRaises(ValueError) as ctx:
                        wallet.build_tx(zero_only.url, w["address"],
                                        recipient_addr, 1 * E,
                                        w["seckey"], w["pubkey"])
                    self.assertIn("insufficient funds", str(ctx.exception))
                finally:
                    zero_only.close()
            finally:
                rpc.close()


class TestCLI(unittest.TestCase):
    def _run_cli(self, args, env_extra=None):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)  # prove the CLI bootstraps itself
        if env_extra:
            env.update(env_extra)
        return subprocess.run([str(CLI)] + args, capture_output=True,
                              text=True, timeout=60, env=env)

    def test_new_address_balance_send_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            datadir = str(Path(tmp) / "w1")
            r = self._run_cli(["new", "--datadir", datadir])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Address: ep1", r.stdout)
            addr = [line.split("Address: ")[1].strip()
                    for line in r.stdout.splitlines()
                    if line.startswith("Address: ")][0]

            r = self._run_cli(["address", "--datadir", datadir])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), addr)

            # Fund the address in the mock RPC, then balance + send via CLI.
            recipient, _ = crypto.generate_keypair()
            recipient_addr = crypto.address_from_pubkey(recipient)
            utxo = {"txid": hashlib.sha256(b"mock-coinbase").hexdigest(),
                    "vout": 0, "amount": 10_000_000_000, "address": addr}
            rpc = MockRPC([utxo])
            try:
                r = self._run_cli(["balance", addr, "--rpc-url", rpc.url])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("10000000000 uEPOCH (100 EPOCH)", r.stdout)

                r = self._run_cli(["send", "--to", recipient_addr,
                                   "--amount", "30",
                                   "--datadir", datadir,
                                   "--rpc-url", rpc.url])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("Submitted.", r.stdout)
                self.assertEqual(len(rpc.accepted), 1)
                tx = rpc.accepted[0]
                self.assertEqual(tx["outputs"][0],
                                 {"address": recipient_addr,
                                  "amount": 3_000_000_000})
            finally:
                rpc.close()

    def test_send_rejects_bad_amounts(self):
        with tempfile.TemporaryDirectory() as tmp:
            datadir = str(Path(tmp) / "w2")
            self.assertEqual(
                self._run_cli(["new", "--datadir", datadir]).returncode, 0)
            recipient, _ = crypto.generate_keypair()
            to = crypto.address_from_pubkey(recipient)
            rpc = MockRPC([])
            try:
                for bad in ["0", "-1", "0.000000001", "abc", "1.000000001"]:
                    r = self._run_cli(["send", "--to", to, "--amount", bad,
                                       "--datadir", datadir,
                                       "--rpc-url", rpc.url])
                    self.assertNotEqual(r.returncode, 0, f"amount {bad!r}")
                    self.assertIn("error:", r.stderr)
                self.assertEqual(len(rpc.accepted), 0)
            finally:
                rpc.close()

    def test_cli_with_venv_python_directly(self):
        with tempfile.TemporaryDirectory() as tmp:
            datadir = str(Path(tmp) / "w3")
            env = dict(os.environ)
            env.pop("PYTHONPATH", None)
            r = subprocess.run([str(VENV_PYTHON), str(CLI), "new",
                                "--datadir", datadir],
                               capture_output=True, text=True, timeout=60,
                               env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Address: ep1", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
