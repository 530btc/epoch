"""EPOCH wallet — keystore file, balance lookup, tx building/signing (TESTNET ONLY).

Keystore file: ``<datadir>/wallet.json`` (mode 0600), JSON fields:
    {"address": "ep1...", "pubkey_hex": "<hex>", "seckey_hex": "<hex>"}

WARNING: the keystore holds the private key in PLAINTEXT. It is a testnet
reference wallet only — protect the file (0600, local disk only) and never
copy it anywhere untrusted, never commit it, never paste its contents.
There is no encryption / passphrase in this version by design (kept minimal
for the testnet reference implementation); that is a known limitation, not
an oversight.

Public interface:
    new_wallet(datadir) -> wallet dict
    load_wallet(datadir) -> wallet dict
    get_balance(rpc_url, address) -> int (uEPOCH)
    build_tx(rpc_url, from_addr, to_addr, amount_uEPOCH, seckey, pubkey) -> tx dict
    send_tx(rpc_url, tx) -> result (txid string from the node)
    canonical(obj) -> bytes
    compute_txid(tx) -> str

RPC note (DECISION — see also the handoff report):
    implementation.md §6 lists ``getbalance(address)`` but no UTXO-listing
    method, and building a transaction needs the address's UTXOs. This
    module therefore calls a ``listunspent(address)`` RPC method, which is
    NOT in the frozen spec yet: the node worker must implement it
    (``listunspent`` returns [{"txid", "vout", "amount", "address"}, ...]
    with ``amount`` in uEPOCH). The coordinator will enforce this at
    integration. Until the node implements it, tests use a mock RPC server.

Canonical JSON note:
    ``canonical(obj)`` here is a tiny local helper
    (``json.dumps(obj, sort_keys=True, separators=(",", ":"))`` encoded
    UTF-8) — identical to the §4 definition. The coordinator will unify
    it with ``types.py`` at integration; until then this module does not
    import ``types.py`` so the wallet stays usable standalone.

Transaction format (implementation.md §4):
    {"inputs": [{"txid", "vout", "pubkey", "sig"}],
     "outputs": [{"address", "amount"}]}
    txid = sha256(canonical({"inputs": [{"txid", "vout"}...],
                             "outputs": [...]})) — WITHOUT pubkey/sig.
    Each input's signature = ML-DSA sign of the raw txid bytes.
    Fee = sum(inputs) - sum(outputs) >= 0. This wallet builds fee-0
    transactions: any input surplus is returned to the sender as a change
    output, so fee is exactly 0 unless the caller later edits the tx.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import urllib.error
import urllib.request
from pathlib import Path

try:  # package import (normal: python -m / PYTHONPATH=src)
    from .crypto import (
        address_from_pubkey,
        generate_keypair,
        keypair_from_hex,
        keypair_to_hex,
        sign,
        verify,
    )
except ImportError:  # direct script execution fallback
    from epochcore.crypto import (  # type: ignore[no-redef]
        address_from_pubkey,
        generate_keypair,
        keypair_from_hex,
        keypair_to_hex,
        sign,
        verify,
    )

__all__ = [
    "canonical",
    "compute_txid",
    "new_wallet",
    "load_wallet",
    "get_balance",
    "list_unspent",
    "build_tx",
    "send_tx",
    "validate_address",
    "WALLET_FILENAME",
    "DEFAULT_DATADIR",
]

WALLET_FILENAME = "wallet.json"
DEFAULT_DATADIR = Path.home() / ".epoch"
DEFAULT_RPC_URL = "http://127.0.0.1:19332"
_RPC_TIMEOUT = 10  # seconds


# ---------------------------------------------------------------------------
# Canonical JSON / txid (implementation.md §4)
# ---------------------------------------------------------------------------

def canonical(obj) -> bytes:
    """Canonical serialization: sorted keys, compact separators, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_txid(tx: dict) -> str:
    """txid of a (possibly signed) tx: hash of inputs (txid/vout only) + outputs."""
    skeleton = {
        "inputs": [
            {"txid": inp["txid"], "vout": inp["vout"]}
            for inp in tx["inputs"]
        ],
        "outputs": tx["outputs"],
    }
    return hashlib.sha256(canonical(skeleton)).hexdigest()


# ---------------------------------------------------------------------------
# Address validation
# ---------------------------------------------------------------------------

_BASE32_ALPHABET = set("abcdefghijklmnopqrstuvwxyz234567")


def validate_address(address) -> bool:
    """True iff ``address`` has the EPOCH shape: 'ep1' + 32 lowercase base32 chars."""
    return (
        isinstance(address, str)
        and len(address) == 35
        and address.startswith("ep1")
        and all(c in _BASE32_ALPHABET for c in address[3:])
    )


# ---------------------------------------------------------------------------
# Keystore file
# ---------------------------------------------------------------------------

def _keystore_path(datadir) -> Path:
    return Path(datadir) / WALLET_FILENAME


def new_wallet(datadir) -> dict:
    """Create a new wallet in ``datadir`` and save its keystore (mode 0600).

    Returns the wallet dict (see load_wallet). Raises FileExistsError if
    a keystore already exists in ``datadir`` — never silently overwrite an
    existing key, which would destroy access to its funds.
    """
    datadir = Path(datadir)
    datadir.mkdir(parents=True, exist_ok=True)
    path = _keystore_path(datadir)
    if path.exists():
        raise FileExistsError(f"wallet already exists: {path}")

    pubkey, seckey = generate_keypair()
    pubkey_hex, seckey_hex = keypair_to_hex(pubkey, seckey)
    record = {
        "address": address_from_pubkey(pubkey),
        "pubkey_hex": pubkey_hex,
        "seckey_hex": seckey_hex,
    }
    # O_EXCL + 0o600: fail if the file appears between the check and the
    # write, and never create it world-readable even briefly.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2, sort_keys=True)
            f.write("\n")
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)
    return {
        "address": record["address"],
        "pubkey": pubkey,
        "seckey": seckey,
        "pubkey_hex": pubkey_hex,
        "seckey_hex": seckey_hex,
        "datadir": str(datadir),
    }


def load_wallet(datadir) -> dict:
    """Load the keystore from ``datadir``.

    Returns {"address", "pubkey" (bytes), "seckey" (bytes),
    "pubkey_hex", "seckey_hex", "datadir"}. Raises FileNotFoundError if
    there is no keystore, ValueError if the file is malformed or the
    stored address does not match the stored pubkey (tampered file).
    Best-effort tightens the file mode to 0600 on load.
    """
    datadir = Path(datadir)
    path = _keystore_path(datadir)
    if not path.exists():
        raise FileNotFoundError(
            f"no wallet in {datadir} — run `epoch-wallet new` first"
        )
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"corrupt keystore {path}: {exc}") from exc
    if not isinstance(record, dict):
        raise ValueError(f"corrupt keystore {path}: expected a JSON object")
    for field in ("address", "pubkey_hex", "seckey_hex"):
        if field not in record:
            raise ValueError(f"corrupt keystore {path}: missing '{field}'")
    pubkey, seckey = keypair_from_hex(record["pubkey_hex"], record["seckey_hex"])
    address = record["address"]
    if not validate_address(address):
        raise ValueError(f"corrupt keystore {path}: bad address {address!r}")
    if address_from_pubkey(pubkey) != address:
        raise ValueError(
            f"corrupt keystore {path}: address does not match pubkey"
        )
    try:
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            os.chmod(path, 0o600)
    except OSError:
        pass
    return {
        "address": address,
        "pubkey": pubkey,
        "seckey": seckey,
        "pubkey_hex": record["pubkey_hex"],
        "seckey_hex": record["seckey_hex"],
        "datadir": str(datadir),
    }


# ---------------------------------------------------------------------------
# RPC client (local HTTP JSON-RPC)
# ---------------------------------------------------------------------------

def _rpc_call(rpc_url: str, method: str, params: list) -> object:
    """One JSON-RPC 2.0 call. Returns the ``result`` value.

    Raises RuntimeError on transport failure, a JSON-RPC ``error`` object,
    or a malformed response. Tolerant of a server that returns the bare
    value instead of a {"result": ...} envelope.
    """
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    request = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=_RPC_TIMEOUT) as resp:
            body = resp.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"RPC {method} failed: HTTP {exc.code} from {rpc_url}"
        ) from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise RuntimeError(
            f"RPC {method} failed: cannot reach {rpc_url}: {exc}"
        ) from exc
    try:
        data = json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"RPC {method} failed: bad JSON response: {exc}") from exc
    if isinstance(data, dict) and data.get("error") is not None:
        raise RuntimeError(f"RPC {method} failed: {data['error']}")
    if isinstance(data, dict) and "result" in data:
        return data["result"]
    return data


def _as_int(value, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeError(f"RPC returned non-integer {what}: {value!r}")
    return value


def get_balance(rpc_url: str, address: str) -> int:
    """Balance of ``address`` in uEPOCH (via RPC ``getbalance``)."""
    if not validate_address(address):
        raise ValueError(f"invalid EPOCH address: {address!r}")
    result = _rpc_call(rpc_url, "getbalance", [address])
    if isinstance(result, dict):
        for key in ("balance", "amount", "total"):
            if key in result:
                return _as_int(result[key], "balance")
        raise RuntimeError(f"RPC getbalance returned unknown dict: {result!r}")
    return _as_int(result, "balance")


def list_unspent(rpc_url: str, address: str) -> list[dict]:
    """UTXOs of ``address`` (via RPC ``listunspent`` — see module docstring).

    Returns [{"txid": str, "vout": int, "amount": int (uEPOCH),
    "address": str}, ...]. Raises RuntimeError if the node does not
    implement ``listunspent`` (the node worker must add it).
    """
    if not validate_address(address):
        raise ValueError(f"invalid EPOCH address: {address!r}")
    result = _rpc_call(rpc_url, "listunspent", [address])
    if not isinstance(result, list):
        raise RuntimeError(f"RPC listunspent returned non-list: {result!r}")
    utxos = []
    for entry in result:
        if not isinstance(entry, dict):
            raise RuntimeError(f"RPC listunspent bad entry: {entry!r}")
        txid = entry.get("txid")
        vout = entry.get("vout")
        amount = entry.get("amount")
        if (
            not isinstance(txid, str)
            or len(txid) != 64
            or not isinstance(vout, int)
            or isinstance(vout, bool)
            or vout < 0
            or not isinstance(amount, int)
            or isinstance(amount, bool)
            or amount < 0
        ):
            raise RuntimeError(f"RPC listunspent bad entry: {entry!r}")
        utxos.append(
            {
                "txid": txid,
                "vout": vout,
                "amount": amount,
                "address": entry.get("address", address),
            }
        )
    return utxos


# ---------------------------------------------------------------------------
# Transaction building / sending
# ---------------------------------------------------------------------------

def build_tx(
    rpc_url: str,
    from_addr: str,
    to_addr: str,
    amount_uEPOCH: int,
    seckey: bytes,
    pubkey: bytes,
) -> dict:
    """Build and sign a transaction spending ``amount_uEPOCH`` to ``to_addr``.

    Fetches UTXOs via ``listunspent``, selects largest-first (skipping
    zero-value UTXOs, which can never contribute) until the amount is
    covered, returns any surplus to ``from_addr`` as a change output
    (fee is therefore exactly 0), computes the txid over the unsigned
    skeleton (implementation.md §4), and signs each input over the raw
    txid bytes with ``seckey``.

    Raises ValueError on a bad amount / address / key mismatch, and on
    insufficient funds (message states the available total).
    """
    if isinstance(amount_uEPOCH, bool) or not isinstance(amount_uEPOCH, int):
        raise ValueError("amount_uEPOCH must be an integer number of uEPOCH")
    if amount_uEPOCH <= 0:
        raise ValueError("amount_uEPOCH must be positive")
    if not validate_address(from_addr):
        raise ValueError(f"invalid sender address: {from_addr!r}")
    if not validate_address(to_addr):
        raise ValueError(f"invalid recipient address: {to_addr!r}")
    if address_from_pubkey(pubkey) != from_addr:
        raise ValueError("pubkey does not match from_addr — refusing to sign")

    utxos = list_unspent(rpc_url, from_addr)
    # Zero-value UTXOs can never contribute (and after the reward hits 0
    # the chain accumulates thousands of them); skip them entirely.
    # Largest-first: pick the fewest inputs that cover the amount, so a
    # spend stays small even on a chain littered with dust. Tie-break by
    # (txid, vout) for determinism.
    selected: list[dict] = []
    total = 0
    for utxo in sorted(
        (u for u in utxos if u["amount"] > 0),
        key=lambda u: (-u["amount"], u["txid"], u["vout"]),
    ):
        selected.append(utxo)
        total += utxo["amount"]
        if total >= amount_uEPOCH:
            break
    if total < amount_uEPOCH:
        raise ValueError(
            f"insufficient funds: need {amount_uEPOCH} uEPOCH, "
            f"have {total} uEPOCH in {len(utxos)} UTXO(s)"
        )

    outputs = [{"address": to_addr, "amount": amount_uEPOCH}]
    change = total - amount_uEPOCH
    if change > 0:
        outputs.append({"address": from_addr, "amount": change})

    skeleton_inputs = [
        {"txid": u["txid"], "vout": u["vout"]} for u in selected
    ]
    txid = hashlib.sha256(
        canonical({"inputs": skeleton_inputs, "outputs": outputs})
    ).hexdigest()
    txid_bytes = bytes.fromhex(txid)

    inputs = []
    for utxo in selected:
        inputs.append(
            {
                "txid": utxo["txid"],
                "vout": utxo["vout"],
                "pubkey": bytes(pubkey).hex(),
                "sig": sign(seckey, txid_bytes).hex(),
            }
        )
    return {"inputs": inputs, "outputs": outputs}


def send_tx(rpc_url: str, tx: dict) -> object:
    """Submit a signed tx via RPC ``sendrawtransaction``; returns the result.

    The node is expected to return the txid string. Raises ValueError on a
    malformed tx dict, RuntimeError on RPC failure / node rejection.
    """
    if not isinstance(tx, dict) or not tx.get("inputs") or not tx.get("outputs"):
        raise ValueError("tx must have non-empty inputs and outputs")
    return _rpc_call(rpc_url, "sendrawtransaction", [tx])


# ---------------------------------------------------------------------------
# Self-test (mock RPC server; run: python -m epochcore.wallet)
# ---------------------------------------------------------------------------

def _self_test() -> None:
    import tempfile
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    checks = []

    def check(name: str, ok: bool) -> None:
        checks.append((name, ok))
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")

    print("epochcore.wallet self-test")

    # --- keystore round-trip (no RPC needed) ---
    with tempfile.TemporaryDirectory() as tmp:
        wallet = new_wallet(tmp)
        path = Path(tmp) / WALLET_FILENAME
        check("new_wallet returns address matching pubkey",
              wallet["address"] == address_from_pubkey(wallet["pubkey"]))
        check("keystore file mode is 0600",
              stat.S_IMODE(path.stat().st_mode) == 0o600)
        loaded = load_wallet(tmp)
        check("wallet round-trip (new -> load -> same address/keys)",
              loaded["address"] == wallet["address"]
              and loaded["pubkey"] == wallet["pubkey"]
              and loaded["seckey"] == wallet["seckey"])
        try:
            new_wallet(tmp)
            check("new_wallet refuses to overwrite existing keystore", False)
        except FileExistsError:
            check("new_wallet refuses to overwrite existing keystore", True)
        try:
            load_wallet(str(Path(tmp) / "missing"))
            check("load_wallet raises on missing keystore", False)
        except FileNotFoundError:
            check("load_wallet raises on missing keystore", True)
        check("validate_address accepts real address / rejects junk",
              validate_address(wallet["address"])
              and not validate_address("ep1!!!")
              and not validate_address(wallet["address"][:-1]))

    # --- mock RPC + tx build/sign/send ---
    with tempfile.TemporaryDirectory() as tmp:
        wallet = new_wallet(tmp)
        addr = wallet["address"]
        recipient_pub, _ = generate_keypair()
        recipient = address_from_pubkey(recipient_pub)
        # One UTXO of 100 EPOCH for the sender.
        utxo_txid = hashlib.sha256(b"mock-coinbase").hexdigest()
        utxos = [{"txid": utxo_txid, "vout": 0, "amount": 10_000_000_000,
                  "address": addr}]
        accepted: list[dict] = []

        class MockHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(
                    int(self.headers.get("Content-Length", 0))))
                method, params = req.get("method"), req.get("params", [])
                if method == "getbalance":
                    result = sum(u["amount"] for u in utxos
                                 if u["address"] == params[0])
                elif method == "listunspent":
                    result = [dict(u) for u in utxos
                              if u["address"] == params[0]]
                elif method == "sendrawtransaction":
                    tx = params[0]
                    # Server-side validation, mirroring the §4 rules.
                    txid = compute_txid(tx)
                    for inp in tx["inputs"]:
                        assert inp["txid"] == utxo_txid and inp["vout"] == 0
                        assert address_from_pubkey(
                            bytes.fromhex(inp["pubkey"])) == addr
                        assert verify(bytes.fromhex(inp["pubkey"]),
                                      bytes.fromhex(txid),
                                      bytes.fromhex(inp["sig"]))
                    assert sum(o["amount"] for o in tx["outputs"]) == sum(
                        u["amount"] for u in utxos)
                    accepted.append(tx)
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

        server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        rpc_url = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            check("get_balance via mock RPC = 100 EPOCH in uEPOCH",
                  get_balance(rpc_url, addr) == 10_000_000_000)
            check("list_unspent returns the mock UTXO",
                  list_unspent(rpc_url, addr) == utxos)

            tx = build_tx(rpc_url, addr, recipient, 30_000_000_000 // 10,
                          wallet["seckey"], wallet["pubkey"])
            # 30 EPOCH = 3,000,000,000 uEPOCH; change = 7,000,000,000.
            check("build_tx outputs: 30 EPOCH to recipient + change to self",
                  tx["outputs"] == [{"address": recipient, "amount": 3_000_000_000},
                                    {"address": addr, "amount": 7_000_000_000}])
            txid = compute_txid(tx)
            check("tx inputs verify against mock UTXO set",
                  all(verify(bytes.fromhex(i["pubkey"]), bytes.fromhex(txid),
                             bytes.fromhex(i["sig"])) for i in tx["inputs"])
                  and all(i["pubkey"] == wallet["pubkey"].hex()
                          for i in tx["inputs"]))
            check("send_tx returns the txid and mock node accepts it",
                  send_tx(rpc_url, tx) == txid and len(accepted) == 1)
            try:
                build_tx(rpc_url, addr, recipient, 10_000_000_001,
                         wallet["seckey"], wallet["pubkey"])
                check("build_tx rejects insufficient funds", False)
            except ValueError as exc:
                check("build_tx rejects insufficient funds",
                      "insufficient funds" in str(exc))
            try:
                build_tx(rpc_url, addr, recipient, 0,
                         wallet["seckey"], wallet["pubkey"])
                check("build_tx rejects zero amount", False)
            except ValueError:
                check("build_tx rejects zero amount", True)
            try:
                build_tx(rpc_url, recipient, recipient, 1,
                         wallet["seckey"], wallet["pubkey"])
                check("build_tx rejects pubkey/address mismatch", False)
            except ValueError:
                check("build_tx rejects pubkey/address mismatch", True)
        finally:
            server.shutdown()
            server.server_close()

    failed = [n for n, ok in checks if not ok]
    print(f"wallet self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    _self_test()
