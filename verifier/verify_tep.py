#!/usr/bin/env python3
"""Standalone verifier for F-Procure Tender Evidence Packages (TEP).

Needs only the exported ZIP and, for the on-chain steps, a JSON-RPC endpoint
for the chain the tender ran on. It does not contact F-Procure or its database.
Dependencies: Python 3.9+, pycryptodome (Keccak-256) and cryptography (P-256).

Steps:
  1  package digest: SHA-256 of the ZIP bytes (the value anchored on chain)
  2  archive readable, entry names unique and plain (no paths)
  3  manifest.json present, parseable, package_type and schema_version known
  4  every file the schema version requires is listed in the manifest
  5  every listed file is present                               (missing file)
  6  every listed file's SHA-256 matches the manifest             (modified file)
  7  every file in the archive is listed in the manifest          (added file)
  8  manifest tender/version agree with tender.json, chain_context.json and the claim
  9  anchor transaction: right chain, mined, successful, sent to the anchor contract
 10  EvidenceAnchored event from the anchor contract carries this package digest
     (v2 event: also this tender reference and version; v1 event: digest only)
 11  anchor state: contract still maps (tender, version) to this digest and
     reports whether a later version supersedes it (v2 contract only)
 12  on-chain lifecycle: the procurement contract's commit, reveal and award
     events for this tender all appear in bids.json/events.json with the same
     vendor, commitment, amount and transaction, and each commitment's
     signature uses the passkey ID the contract recorded for it
 13  passkey assertions: each bid's commit signature verifies against its
     passkey in passkeys.json (WebAuthn type, challenge = commit digest,
     user present and verified flags, low-s P-256 signature)

Steps 1 to 8 and 13 need no network. Steps 9 to 12 are reported as not_run
when the RPC, contract or anchor transaction they need is not supplied, or
when the endpoint cannot answer (unreachable, timeout, rate limit): an RPC
failure is not evidence about the package.

Each step is passed, failed, not_applicable (the check has nothing to examine,
e.g. no passkey-signed bids, or step 11 for an event-only anchor) or not_run
(inputs missing or a prerequisite failed). The overall result is
  verified    every step passed or was not applicable    exit 0
  failed      at least one step failed                    exit 1
  incomplete  nothing failed, but at least one step did not run   exit 2
Only "verified" is a full independent verification.
"""
import argparse, base64, hashlib, http.client, io, json, os, sys, urllib.error, urllib.request, zipfile
from Crypto.Hash import keccak
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def k256(b: bytes) -> str:
    h = keccak.new(digest_bits=256); h.update(b); return "0x" + h.hexdigest()


FILES_V1 = sorted([
    "anomalies.json", "audit_export.json", "bids.json", "erp_sync.json",
    "escrow.json", "events.json", "governance_notes.json",
    "onchain_references.json", "passkeys.json", "tender.json",
    "verifier_instructions.json",
])
# Early 1.0.0 packages predate passkeys.json.
# Real packages are a few hundred KB; this bounds what a hostile archive can inflate to.
MAX_UNCOMPRESSED = 256 * 1024 * 1024
MAX_ENTRY = 64 * 1024 * 1024
# A ZIP file larger than this is refused before it is read into memory.
MAX_ARCHIVE = MAX_UNCOMPRESSED + 16 * 1024 * 1024
JSON_TYPES = {"tender.json": dict, "chain_context.json": dict, "bids.json": list, "events.json": list, "passkeys.json": list}
REQUIRED_FILES = {"1.0.0": [n for n in FILES_V1 if n != "passkeys.json"], "1.1.0": sorted(FILES_V1 + ["chain_context.json"])}

TOPIC_V2 = k256(b"EvidenceAnchored(bytes32,uint32,bytes32,address,uint256)")
TOPIC_V1 = k256(b"EvidenceAnchored(bytes32,address,uint256)")
SEL_ANCHORS = k256(b"anchors(bytes32,uint32)")[:10]
SEL_LATEST = k256(b"latestVersion(bytes32)")[:10]
T_COMMITTED = k256(b"BidCommitted(uint256,bytes32,bytes32,bytes32)")
T_REVEALED = k256(b"BidRevealed(uint256,bytes32,uint256)")
T_AWARDED = k256(b"TenderAwarded(uint256,bytes32,uint256)")
T_CREATED = k256(b"TenderCreated(uint256,bytes32,bytes3,uint64,uint64)")
COMMIT_TYPEHASH = k256(b"FProcureCommit(uint256 chainId,address verifyingContract,uint256 tenderId,bytes32 vendorId,bytes32 commitHash)")
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class RPCUnavailable(Exception):
    """The endpoint could not answer (unreachable, timeout, HTTP error, rate
    limit or JSON-RPC error). This is not evidence about the package."""


def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.loads(r.read())
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        raise RPCUnavailable(f"{method}: {e}") from e
    if not isinstance(out, dict) or "result" not in out:
        raise RPCUnavailable(f"{method}: {out.get('error') if isinstance(out, dict) else out}")
    return out["result"]


def word(v) -> bytes:
    if isinstance(v, int): return v.to_bytes(32, "big")
    b = bytes.fromhex(v[2:] if v.startswith("0x") else v)
    return b.rjust(32, b"\0")


def vendor_id(uuid: str) -> str:
    return "0x" + uuid.replace("-", "").lower().rjust(64, "0")


def commit_digest(chain_id, contract, tender_id, vid, commit_hash) -> bytes:
    data = b"".join(word(x) for x in (COMMIT_TYPEHASH, chain_id, contract, tender_id, vid, commit_hash))
    return bytes.fromhex(k256(data)[2:])


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def verify_assertion(challenge: bytes, a: dict, qx: str, qy: str) -> str:
    """Mirrors OpenZeppelin WebAuthn.verify(requireUV = true). Returns '' or the failure."""
    try:
        return _verify_assertion(challenge, a, qx, qy)
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as e:
        return f"malformed assertion or passkey ({type(e).__name__}: {e})"


def _verify_assertion(challenge: bytes, a: dict, qx: str, qy: str) -> str:
    cd = a["clientDataJSON"]
    auth = bytes.fromhex(a["authenticatorData"][2:])
    if len(auth) <= 36: return "authenticatorData too short"
    t = '"type":"webauthn.get"'
    if cd[a["typeIndex"]:a["typeIndex"] + len(t)] != t: return "type is not webauthn.get"
    c = f'"challenge":"{b64url(challenge)}"'
    if cd[a["challengeIndex"]:a["challengeIndex"] + len(c)] != c: return "challenge is not this bid's commit digest"
    f = auth[32]
    if not f & 0x01 or not f & 0x04: return "user present/verified flag not set"
    if f & 0x10 and not f & 0x08: return "backup state without backup eligibility"
    r, s = int(a["r"], 16), int(a["s"], 16)
    if not 0 < r < P256_N or not 0 < s <= P256_N // 2: return "signature out of range or high s"
    try:
        key = ec.EllipticCurvePublicNumbers(int(qx, 16), int(qy, 16), ec.SECP256R1()).public_key()
        key.verify(encode_dss_signature(r, s), auth + hashlib.sha256(cd.encode()).digest(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return "P-256 signature does not verify"
    return ""


def get_logs(url, contract, topics, start, end, span):
    logs, b = [], start
    while b <= end:
        e = min(b + span - 1, end)
        logs += rpc(url, "eth_getLogs", [{"address": contract, "topics": topics, "fromBlock": hex(b), "toBlock": hex(e)}])
        b = e + 1
    return logs


def signing_key(b, passkeys):
    """keccak256(qx, qy) of the passkey step 13 checks this bid's signature against."""
    a = b.get("commit_signature")
    if not isinstance(a, dict): return None
    keys = {(p.get("key_id") or "").lower(): p for p in passkeys if isinstance(p, dict) and p.get("key_id")}
    keys.update({p.get("id"): p for p in passkeys if isinstance(p, dict) and p.get("id")})
    p = keys.get((a.get("key_id") or "").lower()) or keys.get(b.get("passkey_id"))
    try: return k256(word(p["public_key_x"]) + word(p["public_key_y"])).lower()
    except (KeyError, TypeError, ValueError, AttributeError): return None


def lifecycle_check(url, procure, t, bids, events, span, from_block=None, end_block=None, passkeys=()):
    """Compares the tender's on-chain commit/reveal/award events with the package."""
    tid = t.get("contract_tender_id")
    # The verifier asked for an on-chain check, so a package that claims no
    # on-chain tender (null or SIM-) fails rather than skipping it.
    if tid is None or not str(tid).isdigit(): return False, f"tender has no on-chain ID ({tid}) on the supplied procurement contract"
    tid_topic = "0x" + word(int(tid)).hex()
    # Search from the earliest block of any transaction the package records
    # (or from_block) to the anchor block (or the chain tip). The range must hold
    # the tender's TenderCreated event, which precedes all of its bids, so a
    # package that omits its earliest transactions cannot narrow the search.
    hashes = {t.get("create_tx_hash"), t.get("award_tx_hash")}
    hashes |= {b.get("commit_tx_hash") for b in bids} | {e.get("tx_hash") for e in events}
    blocks = []
    for h in sorted(x for x in hashes if isinstance(x, str) and x.startswith("0x") and len(x) == 66):
        rc = rpc(url, "eth_getTransactionReceipt", [h])
        if rc: blocks.append(int(rc["blockNumber"], 16))
    if from_block is None and not blocks:
        return False, "the package records no transaction of this tender, so the event search has no start block: pass --from-block"
    start = from_block if from_block is not None else min(blocks)
    end = end_block if end_block is not None else int(rpc(url, "eth_blockNumber", []), 16)
    logs = get_logs(url, procure, [[T_CREATED, T_COMMITTED, T_REVEALED, T_AWARDED], tid_topic], start, end, span)
    if not any(lg["topics"][0].lower() == T_CREATED for lg in logs):
        return False, f"TenderCreated for on-chain tender {tid} not in blocks {start}-{end}: the package omits its earliest transactions, or pass --from-block"
    created = next(lg for lg in logs if lg["topics"][0].lower() == T_CREATED)
    logs = [lg for lg in logs if lg["topics"][0].lower() != T_CREATED]
    by_vendor = {}
    for b in bids:
        if b.get("vendor_id"): by_vendor.setdefault(vendor_id(b["vendor_id"]), []).append(b)
    pkg_txs = {(e.get("tx_hash") or "").lower() for e in events}
    pkg_txs |= {(b.get("commit_tx_hash") or "").lower() for b in bids}
    pkg_txs |= {(t.get(k) or "").lower() for k in ("create_tx_hash", "award_tx_hash")}
    probs, last_commit, last_commit_tx, last_key = [], {}, {}, {}
    # create-tender-onchain registers keccak256(tender UUID) as the externalId.
    if created["topics"][2].lower() != k256(str(t.get("id") or "").encode()).lower():
        probs.append(f"on-chain tender {tid} was created for another tender (externalId is not keccak256 of tender.json id)")
    if t.get("create_tx_hash") and t["create_tx_hash"].lower() != created["transactionHash"].lower():
        probs.append("tender.json create_tx_hash is not the TenderCreated transaction")
    for lg in logs:
        topic, vid = lg["topics"][0].lower(), lg["topics"][2].lower()
        tx = lg["transactionHash"].lower()
        data = lg["data"][2:]
        if tx not in pkg_txs: probs.append(f"tx {tx[:12]}… ({'commit' if topic == T_COMMITTED else 'reveal' if topic == T_REVEALED else 'award'}) not in package")
        vb = by_vendor.get(vid, [])
        if topic == T_COMMITTED:
            last_commit[vid] = "0x" + data[:64]
            last_commit_tx[vid] = tx
            last_key[vid] = "0x" + data[64:128] if len(data) >= 128 else None
        elif topic == T_REVEALED:
            amt = int(data[:64], 16)
            if not any(b.get("revealed_bid_minor") is not None and int(b["revealed_bid_minor"]) == amt for b in vb):
                probs.append(f"on-chain reveal of {amt} by vendor {vid[-32:]} missing from bids.json")
        elif topic == T_AWARDED:
            amt = int(data[:64], 16)
            win = [b for b in bids if b.get("is_winner")]
            if not win or vendor_id(win[0]["vendor_id"]) != vid or int(win[0].get("revealed_bid_minor") or -1) != amt:
                probs.append(f"on-chain award ({vid[-32:]}, {amt}) differs from bids.json winner")
            if t.get("award_tx_hash") and t["award_tx_hash"].lower() != tx:
                probs.append("tender.json award_tx_hash is not the TenderAwarded transaction")
            if t.get("winning_vendor_id") and vendor_id(t["winning_vendor_id"]) != vid:
                probs.append("on-chain award differs from tender.json winning_vendor_id")
    zero = "0x" + "00" * 32
    for vid, ch in last_commit.items():
        match = [b for b in by_vendor.get(vid, []) if (b.get("commit_hash") or "").lower() == ch.lower()]
        if not match:
            probs.append(f"on-chain commitment {ch[:12]}… by vendor {vid[-32:]} missing from bids.json"); continue
        # BidCommitted records the passkey the contract accepted for this
        # commitment; the package's signature must use that same key.
        key = (last_key.get(vid) or "").lower()
        if key and key != zero:
            used = signing_key(match[0], passkeys)
            if used is None: probs.append(f"on-chain commitment {ch[:12]}… by vendor {vid[-32:]} was accepted under passkey {key[:12]}…, but bids.json carries no verifiable signature for it")
            elif used != key: probs.append(f"vendor {vid[-32:]}'s commitment is signed with passkey {used[:12]}…, but the contract accepted it under {key[:12]}…")
    for b in bids:
        vid = vendor_id(b["vendor_id"]) if b.get("vendor_id") else None
        if b.get("commit_tx_hash") and vid in last_commit_tx and (b.get("commit_hash") or "").lower() == last_commit[vid].lower() and b["commit_tx_hash"].lower() != last_commit_tx[vid]:
            probs.append(f"commit_tx_hash of vendor {vid[-32:]}'s bid is not its on-chain commit transaction")
    onchain_vendors = set(last_commit)
    for b in bids:
        if b.get("commit_tx_hash") and b.get("vendor_id") and vendor_id(b["vendor_id"]) not in onchain_vendors:
            probs.append(f"bid {b.get('id')} claims an on-chain commit with no BidCommitted event")
    n = {k: sum(1 for l in logs if l["topics"][0].lower() == k) for k in (T_COMMITTED, T_REVEALED, T_AWARDED)}
    keyed = sum(1 for k in last_key.values() if k and k.lower() != zero)
    ok_detail = f"tender {tid}: {n[T_COMMITTED]} commits ({keyed} with passkey IDs matching the package), {n[T_REVEALED]} reveals, {n[T_AWARDED]} award, blocks {start}-{end}"
    return (not probs), "; ".join(probs) or ok_detail


def passkey_check(bids, passkeys, chain_id, procure, tid, onchain=False):
    """Re-verifies every bid's commit_signature. Unsigned commitments are
    counted, not failed, for simulated and local tenders, which need no
    passkey. On an on-chain tender the second contract version accepts no
    unsigned commitment, so a mix fails and an all-unsigned package is not_run:
    whether its contract required signatures is checked in step 12."""
    keys = {(p.get("key_id") or "").lower(): p for p in passkeys if isinstance(p, dict)}
    keys.update({p.get("id"): p for p in passkeys if isinstance(p, dict) and p.get("id")})
    signed, unsigned, probs = 0, 0, []
    for i, b in enumerate(bids):
        if not isinstance(b, dict): probs.append(f"bids.json entry {i} is not an object"); continue
        bid = b.get("id", f"#{i}")
        a = b.get("commit_signature")
        if not a:
            unsigned += 1 if b.get("commit_hash") else 0
            continue
        signed += 1
        try:
            p = keys.get((a.get("key_id") or "").lower()) or keys.get(b.get("passkey_id"))
            if not p: probs.append(f"bid {bid}: passkey not in passkeys.json"); continue
            if p.get("vendor_id") and p["vendor_id"] != b.get("vendor_id"): probs.append(f"bid {bid}: passkey belongs to another vendor"); continue
            qx, qy = p["public_key_x"], p["public_key_y"]
            if p.get("key_id") and k256(word(qx) + word(qy)).lower() != p["key_id"].lower(): probs.append(f"bid {bid}: key_id is not keccak256(qx, qy)"); continue
            if p.get("active_at") and b.get("created_at") and b["created_at"] < p["active_at"]: probs.append(f"bid {bid}: signed before the passkey was active")
            if p.get("revoked_at") and b.get("created_at") and b["created_at"] >= p["revoked_at"]: probs.append(f"bid {bid}: signed after the passkey was revoked")
            why = verify_assertion(commit_digest(chain_id, procure, int(tid), vendor_id(b["vendor_id"]), b["commit_hash"]), a, qx, qy)
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            why = f"malformed bid, signature or passkey ({type(e).__name__}: {e})"
        if why: probs.append(f"bid {bid}: {why}")
    note = f"; {unsigned} unsigned commitments" if unsigned else ""
    if onchain and unsigned:
        if signed or probs: probs.append(f"{unsigned} commitments carry no passkey signature")
        else: return None, f"{unsigned} commitments carry no passkey signature; whether the procurement contract required one is checked in step 12 (BidCommitted keyId)"
    if not signed and not probs: return NA, ("no bids" if not unsigned else "no passkey-signed bids") + note
    return (not probs), ("; ".join(probs) or f"{signed} passkey assertions verify") + note


NA = "not_applicable"
STATUS = {True: "passed", False: "failed", None: "not_run", NA: "not_applicable"}
EXIT = {"verified": 0, "failed": 1, "incomplete": 2}


def overall(res):
    """verified only if no step failed and every step ran."""
    if any(r["status"] == "failed" for r in res): return "failed"
    if any(r["status"] == "not_run" for r in res) or len({r["step"] for r in res}) < 13: return "incomplete"
    return "verified"


def not_run_steps(res):
    """Steps reported as not_run, plus steps the run never reached."""
    ran = {r["step"] for r in res if r["status"] != "not_run"}
    return [i for i in range(1, 14) if i not in ran]


def verify(zip_bytes, rpc_url=None, chain_id=None, contract=None, tx=None, tender=None, version=None, procure=None, log_span=30, from_block=None):
    res = []
    def rec(step, name, ok, detail=""):
        res.append({"step": step, "check": name, "status": STATUS[ok], "detail": detail})
        return ok
    digest = "0x" + hashlib.sha256(zip_bytes).hexdigest()
    rec(1, "package_digest", True, digest)
    try:
        z = zipfile.ZipFile(io.BytesIO(zip_bytes))
        names = [i.filename for i in z.infolist()]
        size = sum(i.file_size for i in z.infolist())
        big = [i.filename for i in z.infolist() if i.file_size > MAX_ENTRY]
        # zipfile bounds DEFLATE output by the declared size, but not BZIP2 or
        # LZMA, which inflate each chunk in full. F-Procure writes DEFLATE, so
        # other methods are refused and the declared sizes then bound memory.
        odd = [i.filename for i in z.infolist() if i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)]
        oversized = size > MAX_UNCOMPRESSED or big or odd
        ok = len(names) == len(set(names)) and all("/" not in n and "\\" not in n for n in names) and not oversized
        rec(2, "archive_readable", ok, f"{len(names)} entries, {size} bytes uncompressed"
            + (f" (limit {MAX_UNCOMPRESSED})" if size > MAX_UNCOMPRESSED else "")
            + (f"; over the {MAX_ENTRY}-byte entry limit: " + ", ".join(big) if big else "")
            + ("; compression other than stored or deflate: " + ", ".join(odd) if odd else ""))
        if oversized: return digest, res
    except Exception as e:
        rec(2, "archive_readable", False, str(e)); return digest, res
    if "manifest.json" not in names:
        rec(3, "manifest_valid", False, "manifest.json missing"); return digest, res
    try:
        m = json.loads(z.read("manifest.json"))
        files = m.get("files") if isinstance(m, dict) else None
        ok = isinstance(m, dict) and m.get("package_type") == "tender_evidence_package" and m.get("schema_version") in REQUIRED_FILES and isinstance(files, list)
        bad_entries = [i for i, f in enumerate(files or []) if not (isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("sha256"), str))]
        dup = len({f["name"] for f in files or [] if isinstance(f, dict) and isinstance(f.get("name"), str)}) != len(files or [])
        detail = f"schema {m.get('schema_version') if isinstance(m, dict) else None}, {len(files or [])} files listed"
        if bad_entries: detail += f"; entries without a name and sha256: {bad_entries}"
        elif dup: detail += "; a file is listed twice"
        ok = ok and not bad_entries and not dup
        rec(3, "manifest_valid", ok, detail)
        if not ok: return digest, res
    except Exception as e:
        rec(3, "manifest_valid", False, str(e)); return digest, res
    listed = {f["name"]: f["sha256"] for f in m["files"]}
    req_missing = [n for n in REQUIRED_FILES[m["schema_version"]] if n not in listed]
    rec(4, "required_files_listed", not req_missing, "not listed: " + ", ".join(req_missing) if req_missing else f"all {len(REQUIRED_FILES[m['schema_version']])} required files listed")
    missing = [n for n in listed if n not in names]
    rec(5, "listed_files_present", not missing, "missing: " + ", ".join(missing) if missing else f"all {len(listed)} present")
    norm = lambda h: (h or "").lower().removeprefix("0x")
    data, unreadable = {}, []
    for n in listed:
        if n not in names: continue
        try: data[n] = z.read(n)
        except Exception as e: unreadable.append(f"{n} ({e})")
    bad = [n for n, d in data.items() if hashlib.sha256(d).hexdigest() != norm(listed[n])]
    probs6 = (["mismatch: " + ", ".join(bad)] if bad else []) + (["unreadable: " + ", ".join(unreadable)] if unreadable else [])
    rec(6, "file_hashes_match", not probs6, "; ".join(probs6) or "all match")
    extra = [n for n in names if n != "manifest.json" and n not in listed]
    rec(7, "no_unlisted_files", not extra, "unlisted: " + ", ".join(extra) if extra else "none")

    # Every listed JSON file must parse; an unparseable bids.json must not
    # read as "no bids" and let the passkey step skip.
    probs, parsed = [], {}
    for n in list(data):
        d = data.pop(n)
        if not n.endswith(".json"): continue
        try: obj = json.loads(d)
        except Exception: probs.append(f"{n} is not valid JSON"); continue
        finally: del d
        want = JSON_TYPES.get(n)
        if not want: del obj; continue
        parsed[n] = obj
        if want and not isinstance(parsed[n], want):
            probs.append(f"{n} is not a JSON {'object' if want is dict else 'array'}"); del parsed[n]
        elif want is list and not all(isinstance(x, dict) for x in parsed[n]):
            probs.append(f"{n} has entries that are not objects"); parsed[n] = [x for x in parsed[n] if isinstance(x, dict)]
    load = lambda n, default: parsed.get(n, default)
    t, cc = load("tender.json", {}), load("chain_context.json", {})
    bids, events, passkeys = load("bids.json", []), load("events.json", []), load("passkeys.json", [])
    if t.get("id") != m.get("tender_id"): probs.append("tender.json id differs from manifest")
    if t.get("id") is not None and not isinstance(t.get("id"), str): probs.append("tender.json id is not a string")
    if tender and m.get("tender_id") != tender: probs.append("manifest tender_id differs from claimed tender")
    if version is not None and m.get("package_version") != version: probs.append("manifest version differs from claim")
    if chain_id is not None and cc.get("chain_id") not in (None, chain_id): probs.append(f"chain_context.json chain {cc.get('chain_id')} != expected {chain_id}")
    unset = [f for f, x in (("--tender", tender), ("--version", version), ("--chain-id", chain_id)) if x is None]
    rec(8, "identity_consistent", not probs, "; ".join(probs) or f"tender {m.get('tender_id')} v{m.get('package_version')}" + (f" on {cc.get('chain_name')} ({cc.get('chain_id')})" if cc else "")
        + (f"; expected {', '.join(unset)} not supplied, so identity is the package's own claim" if unset else ""))

    # Contracts named by the package are hints only: a supplier could name its
    # own contract, so the on-chain steps need addresses the verifier supplies.
    domain_chain = chain_id if chain_id is not None else cc.get("chain_id")
    unpinned = lambda flag, name: f"{name} contract not supplied" + (f" (package names {cc[name + '_contract']}; check it independently, then pass {flag})" if cc.get(name + "_contract") else f"; pass {flag}")

    anchor_block = None
    if not (rpc_url and contract and tx):
        why = unpinned("--contract", "anchor") if rpc_url and tx else "no anchor reference supplied"
        for s, n in [(9, "anchor_tx_valid"), (10, "anchor_event_matches"), (11, "anchor_state_current")]:
            rec(s, n, None, why)
    else:
        anchor_block = anchor_steps(rec, rpc_url, chain_id, contract.lower(), tx, digest, m)

    if rpc_url and procure:
        try:
            ok, detail = lifecycle_check(rpc_url, procure.lower(), t, bids, events, log_span, from_block, anchor_block, passkeys)
        except RPCUnavailable as e:
            ok, detail = None, f"RPC unavailable, not evidence of tampering ({e})"
        except Exception as e:
            ok, detail = False, f"error: {e}"
        rec(12, "onchain_lifecycle_matches", ok, detail)
    else:
        rec(12, "onchain_lifecycle_matches", None, unpinned("--procure-contract", "procure") if rpc_url else "no RPC supplied")

    domain_procure = procure or cc.get("procure_contract")
    tender_uuid = t.get("id") if isinstance(t.get("id"), str) else ""
    tender_uuid = tender_uuid.replace("-", "").lower()
    ctid = t.get("contract_tender_id")
    offchain = ctid is None or str(ctid).startswith(("SIM-", "LOCAL-"))
    if offchain and len(tender_uuid) == 32 and all(c in "0123456789abcdef" for c in tender_uuid):
        # Simulated or local-ledger tender: offChainDomain binds bids to the tender UUID.
        ok, detail = passkey_check(bids, passkeys, 0, "0x" + "00" * 20, int(tender_uuid, 16))
        rec(13, "passkey_assertions_valid", ok, detail + " (off-chain domain)")
    elif offchain or not str(ctid).isdigit():
        rec(13, "passkey_assertions_valid", False, f"tender ID {t.get('id')} is not a UUID, or on-chain ID {ctid} is not a number")
    elif domain_chain is not None and not str(domain_chain).isdigit():
        rec(13, "passkey_assertions_valid", False, f"chain ID {domain_chain!r} is not a number")
    elif domain_chain is None or not domain_procure:
        rec(13, "passkey_assertions_valid", None, "chain ID or procurement contract unknown")
    else:
        ok, detail = passkey_check(bids, passkeys, int(domain_chain), domain_procure, t["contract_tender_id"], onchain=True)
        rec(13, "passkey_assertions_valid", ok, detail + ("" if procure else " (domain contract from chain_context.json)"))
    return digest, res


def anchor_steps(rec, rpc_url, chain_id, contract, tx, digest, m):
    cid = None
    try:
        cid = int(rpc(rpc_url, "eth_chainId", []), 16)
        rcpt = rpc(rpc_url, "eth_getTransactionReceipt", [tx])
    except RPCUnavailable as e:
        why = f"RPC unavailable, not evidence of tampering ({e})"
        if cid is not None and chain_id is not None and cid != chain_id:
            # The endpoint is on the wrong chain whatever the receipt says.
            rec(9, "anchor_tx_valid", False, f"chain {cid} != expected {chain_id}")
            rec(10, "anchor_event_matches", False, "no valid anchor transaction"); rec(11, "anchor_state_current", None, "no valid anchor transaction")
            return None
        for s, n in [(9, "anchor_tx_valid"), (10, "anchor_event_matches"), (11, "anchor_state_current")]: rec(s, n, None, why)
        return None
    except Exception as e:
        rec(9, "anchor_tx_valid", False, f"RPC error: {e}"); return None
    probs = []
    if chain_id is not None and cid != chain_id: probs.append(f"chain {cid} != expected {chain_id}")
    if not rcpt: probs.append("transaction not found")
    else:
        if int(rcpt["status"], 16) != 1: probs.append("transaction reverted")
        if (rcpt.get("to") or "").lower() != contract: probs.append("transaction not sent to anchor contract")
    blk = int(rcpt["blockNumber"], 16) if rcpt else None
    if not rec(9, "anchor_tx_valid", not probs, "; ".join(probs) or f"chain {cid}, block {blk}, status 1"):
        rec(10, "anchor_event_matches", False, "no valid anchor transaction"); rec(11, "anchor_state_current", None, "no valid anchor transaction"); return None
    tref = k256(m.get("tender_id", "").encode())
    ver = int(m.get("package_version", 0))
    found, kind = False, None
    for lg in rcpt["logs"]:
        if lg["address"].lower() != contract: continue
        tp = [x.lower() for x in lg["topics"]]
        if tp[0] == TOPIC_V2 and len(tp) == 4:
            kind = "v2"
            if tp[1] == tref and int(tp[2], 16) == ver and tp[3] == digest: found = True
        elif tp[0] == TOPIC_V1 and len(tp) >= 2:
            kind = "v1"
            if tp[1] == digest: found = True
    rec(10, "anchor_event_matches", found, (f"{kind} event binds this digest" + (", tender and version" if kind == "v2" else "")) if found else f"no {kind or 'EvidenceAnchored'} event for this digest/tender/version")
    if kind != "v2":
        rec(11, "anchor_state_current", NA if found else None, "v1 anchor keeps no state" if found else "no matching anchor event"); return blk if found else None
    data = SEL_ANCHORS + tref[2:] + ver.to_bytes(32, "big").hex()
    try:
        stored = rpc(rpc_url, "eth_call", [{"to": contract, "data": data}, "latest"]).lower()
    except RPCUnavailable as e:
        rec(11, "anchor_state_current", None, f"RPC unavailable, not evidence of tampering ({e})"); return blk if found else None
    except AttributeError as e:
        rec(11, "anchor_state_current", False, f"anchor contract returned no readable state ({e})"); return blk if found else None
    if stored != digest:
        rec(11, "anchor_state_current", False, "contract maps this tender/version to a different digest"); return blk if found else None
    try:
        latest = int(rpc(rpc_url, "eth_call", [{"to": contract, "data": SEL_LATEST + tref[2:]}, "latest"]), 16)
    except RPCUnavailable as e:
        rec(11, "anchor_state_current", None, f"contract maps v{ver} to this digest; latest version unknown: RPC unavailable ({e})"); return blk if found else None
    except (AttributeError, ValueError) as e:
        rec(11, "anchor_state_current", False, f"anchor contract returned no readable latest version ({e})"); return blk if found else None
    ok = True
    rec(11, "anchor_state_current", ok, (f"contract maps v{ver} to this digest; latest version v{latest}" + (" (superseded)" if latest > ver else "")) if ok else "contract maps this tender/version to a different digest")
    return blk if found else None


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("zip"); ap.add_argument("--rpc"); ap.add_argument("--chain-id", type=int)
    ap.add_argument("--contract", help="evidence anchor contract, from a source other than the package")
    ap.add_argument("--tx", help="anchor transaction hash")
    ap.add_argument("--procure-contract", help="procurement contract, from a source other than the package")
    ap.add_argument("--log-span", type=int, default=30, help="blocks per eth_getLogs call (public Flare RPCs cap the range)")
    ap.add_argument("--from-block", type=int, help="first block to search for the tender's events (default: earliest block the package records)")
    ap.add_argument("--tender"); ap.add_argument("--version", type=int)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if os.path.getsize(a.zip) > MAX_ARCHIVE:
        why = f"archive is larger than {MAX_ARCHIVE} bytes; not read"
        if a.json: print(json.dumps({"package_digest": None, "result": "failed", "not_run": list(range(2, 14)), "steps": [{"step": 1, "check": "package_digest", "status": "failed", "detail": why}]}, indent=2))
        else: print(f"RESULT: FAILED ({why})")
        sys.exit(1)
    digest, res = verify(open(a.zip, "rb").read(), a.rpc, a.chain_id, a.contract, a.tx, a.tender, a.version, a.procure_contract, a.log_span, a.from_block)
    result = overall(res)
    not_run = not_run_steps(res)
    if a.json: print(json.dumps({"package_digest": digest, "result": result, "not_run": not_run, "steps": res}, indent=2))
    else:
        for r in res: print(f"{r['step']:>2} {r['status']:<14} {r['check']:<26} {r['detail']}")
        print("RESULT:", result.upper() + (f" (steps not run: {', '.join(map(str, not_run))})" if not_run else ""))
    sys.exit(EXIT[result])
