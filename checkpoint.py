"""Detached and inline Ed25519 checkpoint signing and verification."""

import base64
import json
import os
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from canonical import canonical_json


@dataclass(frozen=True)
class Checkpoint:
    seq: int
    entry_hash: str
    line_offset: int  # Byte offset of the start of this checkpoint record in the log file
    next_offset: int  # Byte offset immediately after this record's newline
    signature: str    # Base64 Ed25519 signature over canonical(seq, entry_hash, line_offset, next_offset)

    def signed_payload(self) -> bytes:
        return canonical_json(
            {
                "seq": self.seq,
                "entry_hash": self.entry_hash,
                "line_offset": self.line_offset,
                "next_offset": self.next_offset,
            }
        )


def create_checkpoint(
    seq: int,
    entry_hash: str,
    line_offset: int,
    next_offset: int,
    signing_key: Ed25519PrivateKey,
) -> Checkpoint:
    payload = canonical_json(
        {
            "seq": seq,
            "entry_hash": entry_hash,
            "line_offset": line_offset,
            "next_offset": next_offset,
        }
    )
    sig_b64 = base64.b64encode(signing_key.sign(payload)).decode("ascii")
    return Checkpoint(seq, entry_hash, line_offset, next_offset, sig_b64)


def verify_checkpoint(cp: Checkpoint, public_key: Ed25519PublicKey) -> bool:
    try:
        sig = base64.b64decode(cp.signature.encode("ascii"))
        public_key.verify(sig, cp.signed_payload())
        return True
    except Exception:
        return False


def save_checkpoint(path: str | Path, cp: Checkpoint) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cp_", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(canonical_json(asdict(cp)) + b"\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_checkpoint(path: str | Path) -> Checkpoint:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return Checkpoint(
        seq=int(raw["seq"]),
        entry_hash=str(raw["entry_hash"]),
        line_offset=int(raw["line_offset"]),
        next_offset=int(raw["next_offset"]),
        signature=str(raw["signature"]),
    )
