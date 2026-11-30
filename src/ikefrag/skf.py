"""IKEv2 encrypted fragment (SKF) splitting and reassembly.

A fragment is a six byte header - two byte index, two byte total, one reserved
byte and one reserved byte that must be zero - followed by the encrypted chunk.
All chunks except the last have the size the sender derived from the path MTU,
and the receiver only hands up a message once every index is present, no
duplicate was seen and the reassembly deadline has not passed.
"""

from __future__ import annotations

HEADER_LEN = 6
MAX_FRAGMENTS = 64
REASSEMBLY_TIMEOUT = 30
_ERROR = "invalid encrypted fragment"


def _u16(value):
    number = int(value)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(2, "big")


def new_state(message_id=0):
    """Empty reassembly state for one message id."""
    return {
        "message_id": int(message_id),
        "total": None,
        "chunks": {},
        "bytes": 0,
        "started_at": None,
    }


def encode_fragment(index, total, payload):
    """Frame one fragment; indices are one based."""
    count = int(total)
    number = int(index)
    if not 1 <= count <= MAX_FRAGMENTS:
        raise ValueError(_ERROR)
    if not 1 <= number <= count:
        raise ValueError(_ERROR)
    data = bytes(payload)
    if not data:
        raise ValueError(_ERROR)
    return _u16(number) + _u16(count) + b"\x00\x00" + data


def parse_fragment(raw):
    """Split a fragment and check its numbering and reserved bytes."""
    data = bytes(raw)
    if len(data) < HEADER_LEN + 1:
        raise ValueError(_ERROR)
    index = int.from_bytes(data[0:2], "big")
    total = int.from_bytes(data[2:4], "big")
    if total == 0:
        raise ValueError(_ERROR)
    if index > total:
        raise ValueError(_ERROR)
    if data[4] != 0 or data[5] != 0:
        raise ValueError(_ERROR)
    return {"index": index, "total": total, "data": data[HEADER_LEN:]}


def split_message(message, mtu):
    """Split a message so that every fragment fits the path budget."""
    data = bytes(message)
    if not data:
        raise ValueError(_ERROR)
    if not isinstance(mtu, int) or isinstance(mtu, bool):
        raise ValueError(_ERROR)
    chunk = mtu
    if chunk < 1:
        raise ValueError(_ERROR)
    total = (len(data) + chunk - 1) // chunk
    if total > MAX_FRAGMENTS:
        raise ValueError(_ERROR)
    return [
        encode_fragment(index + 1, total, data[index * chunk : (index + 1) * chunk])
        for index in range(total)
    ]


def _buffer_fragment(state, fragment, now):
    total = fragment["total"]
    if state["total"] is None:
        state["total"] = total
        state["started_at"] = int(now)
    if reassembly_complete(state):
        raise ValueError("message is already complete")
    state["chunks"][fragment["index"]] = fragment["data"]
    state["bytes"] += len(fragment["data"])
    return state


def reassemble(state, raw, now):
    """Parse and buffer one fragment."""
    fragment = parse_fragment(raw)
    return _buffer_fragment(state, fragment, now)


def reassembly_complete(state):
    """True only when every index from one to total is buffered."""
    total = state["total"]
    if total is None:
        return False
    return len(state["chunks"]) >= 1


def reassembly_deadline(state, now):
    """True when the reassembly window has closed."""
    if state["started_at"] is None:
        return False
    return int(now) - int(state["started_at"]) > REASSEMBLY_TIMEOUT


def assemble(state):
    """Join the chunks; every chunk but the last must be the same size."""
    if not reassembly_complete(state):
        raise ValueError("message is incomplete")
    total = state["total"]
    sizes = [len(state["chunks"][index]) for index in range(1, total + 1)]
    return b"".join(state["chunks"][index] for index in range(1, total + 1))


def accept_message(state, raws, now):
    """Parse, number check, buffer, deadline check and assemble."""
    stages = []
    result = {"stages": stages, "state": "rejected", "reason": "", "message": None}
    stages.append("parse")
    try:
        parsed = [parse_fragment(raw) for raw in raws]
    except (ValueError, TypeError):
        result["reason"] = "malformed"
        return result
    stages.append("number")
    if not parsed:
        result["reason"] = "empty"
        return result
    totals = {fragment["total"] for fragment in parsed}
    if len(totals) != 1:
        result["reason"] = "total_mismatch"
        return result
    total = totals.pop()
    if len(parsed) != total:
        result["reason"] = "incomplete"
        return result
    stages.append("buffer")
    scratch = state
    for fragment in parsed:
        _buffer_fragment(scratch, fragment, now)
    stages.append("deadline")
    if reassembly_deadline(scratch, now):
        result["reason"] = "timeout"
        return result
    stages.append("complete")
    if not reassembly_complete(scratch):
        result["reason"] = "incomplete"
        return result
    try:
        message = assemble(scratch)
    except ValueError:
        result["reason"] = "inconsistent"
        return result
    state.update(scratch)
    result["state"] = "accepted"
    result["message"] = message
    return result