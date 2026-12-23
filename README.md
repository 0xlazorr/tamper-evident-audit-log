# tamper-evident-audit-log

Hash-chained append-only audit log with flock concurrency and Ed25519 checkpoints.

## Architecture

Serializes records into NFC-normalized canonical JSON, links entries via SHA-256 hash chains with O(1) locked EOF appends, signs periodic detached Ed25519 checkpoints to expose full-chain recomputation and tail truncation, and supports fast verification from the latest trusted checkpoint.

## Usage & Verification

```bash
python cli.py --log audit.jsonl add alice login --data '{"ip":"10.0.0.1"}'
python cli.py --log audit.jsonl verify
pytest -q tests/test_audit.py
```
