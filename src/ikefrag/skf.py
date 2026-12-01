"""IKEv2 encrypted fragment (SKF) splitting and reassembly.

A fragment is a six byte header - two byte index, two byte total, one reserved
byte and one reserved byte that must be zero - followed by the encrypted chunk.
Indices are one based. Each chunk carries at most the path MTU minus the six
header bytes, and every chunk but the last is the same size.

The receiver groups fragments by their advertised total, refuses duplicate
indices and foreign totals, only reports completion once every index from one
to total is buffered, and rejects anything arriving after the three unit
reassembly window has closed (landing exactly on the deadline is still valid).
"""

from __future__ import annotations

import copy

HEADER_LEN = 6
MAX_FRAGMENTS = 64
REASSEMBLY_TIMEOUT = 3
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
    if not 1 <= total <= MAX_FRAGMENTS:
        raise ValueError(_ERROR)
    if not 1 <= index <= total:
        raise ValueError(_ERROR)
    if data[4] != 0 or data[5] != 0:
        raise ValueError(_ERROR)
    return {"index": index, "total": total, "data": data[HEADER_LEN:]}


def split_message(message, mtu):
    """Split a message so that every fragment fits the path budget.

    The six byte header is part of the path budget, so each fragment carries
    at most ``mtu - HEADER_LEN`` payload bytes and all fragments except the
    last share that length.
    """
    data = bytes(message)
    if not data:
        raise ValueError(_ERROR)
    if not isinstance(mtu, int) or isinstance(mtu, bool):
        raise ValueError(_ERROR)
    chunk = mtu - HEADER_LEN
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
    index = fragment["index"]
    if state["total"] is not None and state["total"] != total:
        # A fragment advertising another total belongs to a different message.
        raise ValueError(_ERROR)
    if reassembly_complete(state):
        raise ValueError("message is already complete")
    if index in state["chunks"]:
        # Duplicate indices are refused and the buffered content is untouched.
        raise ValueError(_ERROR)
    if state["total"] is None:
        state["total"] = total
        state["started_at"] = int(now)
    state["chunks"][index] = fragment["data"]
    state["bytes"] += len(fragment["data"])
    return state


def reassemble(state, raw, now):
    """Parse and buffer one fragment for an open reassembly."""
    fragment = parse_fragment(raw)
    if reassembly_deadline(state, now):
        raise ValueError("reassembly deadline has passed")
    return _buffer_fragment(state, fragment, now)


def reassembly_complete(state):
    """True only when every index from one to total is buffered."""
    total = state["total"]
    if total is None:
        return False
    return set(state["chunks"]) == set(range(1, total + 1))


def reassembly_deadline(state, now):
    """True when the reassembly window has closed.

    The window is ``REASSEMBLY_TIMEOUT`` time units: a fragment landing exactly
    on the deadline is still valid, only a strictly later time is overdue.
    """
    if state["started_at"] is None:
        return False
    return int(now) - int(state["started_at"]) > REASSEMBLY_TIMEOUT


def assemble(state):
    """Join the chunks; every chunk but the last must be the same size."""
    if not reassembly_complete(state):
        raise ValueError("message is incomplete")
    total = state["total"]
    expected_size = len(state["chunks"][1])
    for index in range(2, total):
        if len(state["chunks"][index]) != expected_size:
            raise ValueError("inconsistent fragment sizes")
    return b"".join(state["chunks"][index] for index in range(1, total + 1))


def accept_message(state, raws, now):
    """Run the parse, number, buffer, deadline and complete stages.

    The stages after parsing run on a private scratch copy of the caller's
    state: any failure rejects the whole batch and leaves the caller's state
    unchanged. Re-accepting an already completed message yields the same
    accepted result again.
    """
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
    indices = [fragment["index"] for fragment in parsed]
    if len(indices) != len(set(indices)):
        result["reason"] = "duplicate"
        return result
    expected = list(range(1, total + 1))
    if sorted(indices) != expected:
        result["reason"] = "incomplete"
        return result
    if indices != expected:
        result["reason"] = "out_of_order"
        return result

    # Re-accepting the completed message is idempotent and mutates nothing; a
    # batch for another message falls through to the buffer stage where the
    # foreign total is refused on the scratch copy.
    if reassembly_complete(state) and state["total"] == total:
        stages.extend(["buffer", "deadline", "complete"])
        result["state"] = "accepted"
        result["message"] = assemble(state)
        return result

    # Everything touching the caller's state runs on the scratch copy, so a
    # refusal at this or any later stage leaves the caller's state untouched.
    # The stage labels keep the canonical parse-number-buffer-deadline-complete
    # order; the window itself is tested before buffering so an overdue batch
    # is reported as a timeout rather than as a duplicate of buffered chunks.
    stages.append("buffer")
    scratch = copy.deepcopy(state)
    if reassembly_deadline(scratch, now):
        stages.append("deadline")
        result["reason"] = "timeout"
        return result

    try:
        for fragment in parsed:
            _buffer_fragment(scratch, fragment, now)
    except ValueError:
        result["reason"] = "duplicate"
        return result

    stages.append("deadline")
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
