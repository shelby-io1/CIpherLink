"""Append-only JSON-lines hash chain for the local project demonstration."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _hash(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def validate_chain(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return True, "No events recorded; empty chain is valid."
    previous = "0" * 64
    count = 0
    try:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            block = json.loads(line)
            claimed = block.pop("block_hash")
            if block.get("index") != count or block.get("previous_hash") != previous:
                return False, f"Link or index mismatch at record {line_number}."
            actual = _hash(block)
            if actual != claimed:
                return False, f"Record hash mismatch at record {line_number}."
            previous, count = claimed, count + 1
    except (ValueError, KeyError, TypeError) as exc:
        return False, f"Malformed record: {exc}"
    return True, f"Validated {count} record(s); final hash {previous}."


def append_record(path: Path, sender: str, receiver: str, file_name: str, file_hash: str) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    valid, detail = validate_chain(path)
    if not valid:
        raise ValueError("Refusing to append to a tampered audit chain: " + detail)
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path.exists() else []
    previous = records[-1]["block_hash"] if records else "0" * 64
    block = {
        "index": len(records),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "sender": sender,
        "receiver": receiver,
        "file_name": Path(file_name).name,
        "file_sha256": file_hash,
        "previous_hash": previous,
    }
    block["block_hash"] = _hash(block)
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(block, ensure_ascii=False) + "\n")
    return block
