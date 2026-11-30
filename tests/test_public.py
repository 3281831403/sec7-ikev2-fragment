"""Public smoke tests for IKEv2 encrypted fragment reassembly."""

from __future__ import annotations

import pytest

from ikefrag import (
    HEADER_LEN,
    MAX_FRAGMENTS,
    accept_message,
    assemble,
    encode_fragment,
    new_state,
    parse_fragment,
    reassemble,
    reassembly_complete,
    reassembly_deadline,
    split_message,
)


def raw(index, total, data=b"x", reserved=b"\x00\x00"):
    return index.to_bytes(2, "big") + total.to_bytes(2, "big") + reserved + data


def test_split_message_respects_the_path_mtu() -> None:
    message = bytes(range(256)) * 10
    fragments = split_message(message, 512)
    assert len(fragments) == 6
    assert all(len(item) <= 512 for item in fragments)
    assert all(len(item) > HEADER_LEN for item in fragments)
    parsed = [parse_fragment(item) for item in fragments]
    assert [item["index"] for item in parsed] == [1, 2, 3, 4, 5, 6]
    assert {item["total"] for item in parsed} == {6}
    state = new_state(7)
    for item in fragments:
        reassemble(state, item, 0)
    assert reassembly_complete(state) is True
    assert assemble(state) == message
    with pytest.raises(ValueError):
        split_message(b"", 512)
    with pytest.raises(ValueError):
        split_message(b"abc", HEADER_LEN)


def test_fragment_parser_is_strict_about_numbering() -> None:
    assert parse_fragment(encode_fragment(1, 2, b"ab")) == {
        "index": 1,
        "total": 2,
        "data": b"ab",
    }
    for bad in (
        raw(0, 3),
        raw(1, 0),
        raw(2, 1),
        raw(1, MAX_FRAGMENTS + 1),
        raw(1, 2, b""),
        raw(1, 2, b"x", b"\x01\x00"),
        raw(1, 2, b"x", b"\x00\x01"),
    ):
        with pytest.raises(ValueError):
            parse_fragment(bad)
    with pytest.raises(ValueError):
        encode_fragment(0, 2, b"x")
    with pytest.raises(ValueError):
        encode_fragment(3, 2, b"x")
    with pytest.raises(ValueError):
        encode_fragment(1, 2, b"")


def test_duplicates_and_foreign_totals_are_refused() -> None:
    state = new_state()
    reassemble(state, encode_fragment(1, 2, b"aa"), 0)
    with pytest.raises(ValueError):
        reassemble(state, encode_fragment(1, 2, b"bb"), 0)
    with pytest.raises(ValueError):
        reassemble(state, encode_fragment(2, 3, b"cc"), 0)
    assert state["chunks"] == {1: b"aa"}
    out_of_order = accept_message(
        new_state(),
        [encode_fragment(2, 2, b"bb"), encode_fragment(1, 2, b"aa")],
        0,
    )
    assert out_of_order["state"] == "rejected"
    assert out_of_order["reason"] == "out_of_order"
    assert out_of_order["stages"] == ["parse", "number"]


def test_completion_and_deadline() -> None:
    state = new_state()
    reassemble(state, encode_fragment(1, 2, b"aa"), 100)
    assert reassembly_complete(state) is False
    reassemble(state, encode_fragment(2, 2, b"bb"), 100)
    assert reassembly_complete(state) is True
    assert reassembly_deadline(state, 103) is False
    assert reassembly_deadline(state, 104) is True


def test_assembled_chunks_share_one_size_and_failures_do_not_leak() -> None:
    state = new_state()
    for item in (
        encode_fragment(1, 3, b"aaaa"),
        encode_fragment(2, 3, b"bbbb"),
        encode_fragment(3, 3, b"cc"),
    ):
        reassemble(state, item, 0)
    assert assemble(state) == b"aaaabbbbcc"
    ragged = new_state()
    for item in (
        encode_fragment(1, 3, b"aa"),
        encode_fragment(2, 3, b"bbbb"),
        encode_fragment(3, 3, b"cccc"),
    ):
        reassemble(ragged, item, 0)
    with pytest.raises(ValueError):
        assemble(ragged)
    caller = new_state()
    result = accept_message(
        caller,
        [
            encode_fragment(1, 3, b"aa"),
            encode_fragment(2, 3, b"bbbb"),
            encode_fragment(3, 3, b"cccc"),
        ],
        0,
    )
    assert result["reason"] == "inconsistent"
    assert result["message"] is None
    assert caller["chunks"] == {}
    assert caller["total"] is None
    assert caller["bytes"] == 0