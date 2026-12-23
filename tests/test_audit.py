"""Tests for Tamper-Evident Audit Log."""

import json
import multiprocessing
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from audit_log import AuditLog, canonical_json, compute_entry_hash
from checkpoint import load_checkpoint


def _worker_append(args: tuple[str, str, int]) -> None:
    log_file, actor, count = args
    log = AuditLog(log_file)
    for i in range(count):
        log.append(actor, "write", {"i": i})


def test_canonical_json_unicode_and_nan_rejection():
    # Composed vs decomposed 'e' + acute accent must serialize identically
    b1 = canonical_json({"b": 1, "a": "caf\u00e9"})
    b2 = canonical_json({"a": "cafe\u0301", "b": 1})
    assert b1 == b2

    with pytest.raises(ValueError, match="Non-finite"):
        canonical_json({"x": float("nan")})


def test_edit_delete_reorder_detected(tmp_path: Path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(4):
        log.append("alice", "login", {"attempt": i})
    assert log.verify()[0] is True

    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()

    # Edit middle entry
    edited = list(lines)
    rec = json.loads(edited[1])
    rec["actor"] = "mallory"
    edited[1] = json.dumps(rec)
    (tmp_path / "audit.jsonl").write_text("\n".join(edited) + "\n", encoding="utf-8")
    ok, bad_seq, _ = log.verify()
    assert ok is False and bad_seq == 1

    # Delete middle entry
    (tmp_path / "audit.jsonl").write_text("\n".join([lines[0], lines[2], lines[3]]) + "\n", encoding="utf-8")
    ok, bad_seq, _ = log.verify()
    assert ok is False and bad_seq == 1

    # Reorder entries 1 and 2
    (tmp_path / "audit.jsonl").write_text("\n".join([lines[0], lines[2], lines[1], lines[3]]) + "\n", encoding="utf-8")
    ok, bad_seq, _ = log.verify()
    assert ok is False and bad_seq == 1


def test_signed_checkpoint_fast_verify_and_tail_truncation(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    cp_path = tmp_path / "head.cp"
    log_path = tmp_path / "cp.jsonl"
    log = AuditLog(log_path, checkpoint_interval=5, checkpoint_path=cp_path)

    for i in range(8):
        log.append("alice", "op", {"n": i}, signing_key=priv)

    cp = load_checkpoint(cp_path)
    assert cp.seq == 4
    # Fast verification starting from seq=4 checkpoint
    assert log.verify(public_key=pub, trusted_checkpoint=cp)[0] is True

    # Attacker edits entry 0 and recomputes all hashes
    lines = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines()]
    lines[0]["data"]["n"] = 999
    prev = "0" * 64
    for entry in lines:
        sig = entry.pop("checkpoint_sig", None)
        entry.pop("hash", None)
        entry["prev_hash"] = prev
        h = compute_entry_hash(prev, entry)
        entry["hash"] = h
        if sig:
            entry["checkpoint_sig"] = sig
        prev = h
    log_path.write_text("\n".join(canonical_json(e).decode() for e in lines) + "\n", encoding="utf-8")
    ok, bad_seq, _ = log.verify(public_key=pub)
    assert ok is False and bad_seq == 4

    # Tail truncation below checkpoint is caught via detached checkpoint
    log_path.write_text("\n".join(canonical_json(e).decode() for e in lines[:3]) + "\n", encoding="utf-8")
    ok, _, msg = log.verify(public_key=pub, trusted_checkpoint=cp)
    assert ok is False and "truncation" in msg.lower()


def test_concurrent_multiprocess_writers(tmp_path: Path):
    log_file = str(tmp_path / "concurrent.jsonl")
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(2) as pool:
        pool.map(_worker_append, [(log_file, "procA", 40), (log_file, "procB", 40)])

    log = AuditLog(log_file)
    ok, bad_seq, msg = log.verify()
    assert ok is True, f"Failed at {bad_seq}: {msg}"
    assert len(Path(log_file).read_text(encoding="utf-8").splitlines()) == 80
