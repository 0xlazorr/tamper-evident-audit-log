"""Tamper-evident audit log with O(1) locked append, hash chain, and fast checkpoint verification."""

import base64
import fcntl
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from canonical import canonical_json
from checkpoint import Checkpoint, create_checkpoint, save_checkpoint, verify_checkpoint

GENESIS_HASH = "0" * 64


def compute_entry_hash(prev_hash: str, record: dict) -> str:
    payload = prev_hash.encode("ascii") + canonical_json(record)
    return hashlib.sha256(payload).hexdigest()


def _read_last_nonempty_line(fd: int) -> bytes | None:
    """Read the last non-empty line of an open file descriptor in O(1) time from EOF."""
    end_pos = os.lseek(fd, 0, os.SEEK_END)
    if end_pos == 0:
        return None

    chunk_size = 4096
    buf = b""
    pos = end_pos
    while pos > 0:
        read_len = min(chunk_size, pos)
        pos -= read_len
        os.lseek(fd, pos, os.SEEK_SET)
        buf = os.read(fd, read_len) + buf
        lines = [ln for ln in buf.splitlines() if ln.strip()]
        if len(lines) >= 2 or pos == 0:
            return lines[-1] if lines else None
    return None


class AuditLog:
    def __init__(
        self,
        log_path: str | Path,
        checkpoint_interval: int = 100,
        checkpoint_path: str | Path | None = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.checkpoint_interval = checkpoint_interval
        self.checkpoint_path = Path(checkpoint_path) if checkpoint_path else None

    def append(
        self,
        actor: str,
        action: str,
        data: dict,
        signing_key: Ed25519PrivateKey | None = None,
    ) -> dict:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.log_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            last_raw = _read_last_nonempty_line(fd)
            if last_raw is not None:
                last = json.loads(last_raw.decode("utf-8"))
                seq = int(last["seq"]) + 1
                prev_hash = str(last["hash"])
            else:
                seq = 0
                prev_hash = GENESIS_HASH

            record: dict = {
                "seq": seq,
                "ts": round(time.time(), 6),
                "actor": actor,
                "action": action,
                "data": data,
                "prev_hash": prev_hash,
            }
            entry_hash = compute_entry_hash(prev_hash, record)
            record["hash"] = entry_hash

            if signing_key and (seq + 1) % self.checkpoint_interval == 0:
                sig = signing_key.sign(entry_hash.encode("ascii"))
                record["checkpoint_sig"] = base64.b64encode(sig).decode("ascii")

            line_bytes = canonical_json(record) + b"\n"
            line_offset = os.lseek(fd, 0, os.SEEK_END)
            os.write(fd, line_bytes)
            os.fsync(fd)
            next_offset = line_offset + len(line_bytes)

            if signing_key and (seq + 1) % self.checkpoint_interval == 0 and self.checkpoint_path:
                cp = create_checkpoint(seq, entry_hash, line_offset, next_offset, signing_key)
                save_checkpoint(self.checkpoint_path, cp)

            return record
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def verify(
        self,
        public_key: Ed25519PublicKey | None = None,
        trusted_checkpoint: Checkpoint | None = None,
    ) -> tuple[bool, int | None, str]:
        """Verify the audit log from genesis, or from trusted_checkpoint in O(tail) time."""
        if trusted_checkpoint is not None:
            if public_key is None:
                return False, trusted_checkpoint.seq, "Public key required to verify checkpoint"
            if not verify_checkpoint(trusted_checkpoint, public_key):
                return False, trusted_checkpoint.seq, "Invalid detached checkpoint signature"
            if not self.log_path.exists():
                return False, trusted_checkpoint.seq, "Log file missing (truncated)"

            file_size = self.log_path.stat().st_size
            if file_size < trusted_checkpoint.next_offset:
                return False, trusted_checkpoint.seq, "Tail truncation detected against checkpoint"

            with self.log_path.open("rb") as f:
                f.seek(trusted_checkpoint.line_offset)
                cp_line = f.read(trusted_checkpoint.next_offset - trusted_checkpoint.line_offset)
                try:
                    cp_entry = json.loads(cp_line.decode("utf-8"))
                except Exception:
                    return False, trusted_checkpoint.seq, "Corrupted checkpoint entry in log"
                if (
                    cp_entry.get("seq") != trusted_checkpoint.seq
                    or not hmac.compare_digest(str(cp_entry.get("hash", "")), trusted_checkpoint.entry_hash)
                ):
                    return False, trusted_checkpoint.seq, "Log diverges from trusted checkpoint"

                prev_hash = trusted_checkpoint.entry_hash
                expected_seq = trusted_checkpoint.seq + 1
                for raw_line in f:
                    if not raw_line.strip():
                        continue
                    ok, msg, prev_hash = self._verify_entry_bytes(raw_line, expected_seq, prev_hash, public_key)
                    if not ok:
                        return False, expected_seq, msg
                    expected_seq += 1
            return True, None, "OK"

        if not self.log_path.exists():
            return True, None, "Empty log"

        prev_hash = GENESIS_HASH
        expected_seq = 0
        with self.log_path.open("rb") as f:
            for raw_line in f:
                if not raw_line.strip():
                    continue
                ok, msg, prev_hash = self._verify_entry_bytes(raw_line, expected_seq, prev_hash, public_key)
                if not ok:
                    return False, expected_seq, msg
                expected_seq += 1
        return True, None, "OK"

    @staticmethod
    def _verify_entry_bytes(
        raw_line: bytes,
        expected_seq: int,
        prev_hash: str,
        public_key: Ed25519PublicKey | None,
    ) -> tuple[bool, str, str]:
        try:
            entry = json.loads(raw_line.decode("utf-8"))
        except Exception:
            return False, f"Malformed JSON at seq {expected_seq}", prev_hash

        if entry.get("seq") != expected_seq:
            return False, f"Sequence mismatch at {expected_seq}", prev_hash
        if not hmac.compare_digest(str(entry.get("prev_hash", "")), prev_hash):
            return False, f"prev_hash mismatch at seq {expected_seq}", prev_hash

        sig_b64 = entry.pop("checkpoint_sig", None)
        stored_hash = str(entry.pop("hash", ""))
        calc_hash = compute_entry_hash(prev_hash, entry)
        if not hmac.compare_digest(stored_hash, calc_hash):
            return False, f"Hash mismatch at seq {expected_seq}", prev_hash

        if sig_b64 and public_key:
            try:
                public_key.verify(base64.b64decode(sig_b64), calc_hash.encode("ascii"))
            except Exception:
                return False, f"Invalid checkpoint signature at seq {expected_seq}", prev_hash

        return True, "OK", calc_hash
