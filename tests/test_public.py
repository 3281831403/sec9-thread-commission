"""Public smoke tests for Thread commissioning datasets."""

from __future__ import annotations

import hashlib

import pytest

from thread_commission import (
    check_channel,
    check_ext_pan_id,
    check_network_key,
    check_pan_id,
    commission_state,
    dataset_digest,
    evaluate,
    parse_dataset,
)

PAN = "abcd"
EXTPAN = "0011223344556677"
NETKEY = "00112233445566778899aabbccddeeff"
TEXT = "3=" + NETKEY + "; 0=15; 2=" + EXTPAN + "; 1=" + PAN


def held(stage, reason, state=None, digest=None, tlv=None):
    return {
        "verdict": "none",
        "stage": stage,
        "reason": reason,
        "digest": digest,
        "state": state,
        "tlv": tlv,
    }


def digest(channel="15", pan=PAN, extpan=EXTPAN, key=NETKEY):
    payload = "|".join(("0:" + channel, "1:" + pan, "2:" + extpan, "3:" + key))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def ctx(**overrides):
    base = {"state": "idle", "event": "join"}
    base.update(overrides)
    return base


def test_dataset_has_exactly_four_typed_tlvs() -> None:
    parsed = parse_dataset(TEXT)
    assert parsed["tlv"] == ((3, NETKEY), (0, "15"), (2, EXTPAN), (1, PAN))
    with pytest.raises(ValueError):
        parse_dataset(TEXT + "; 0=16")
    with pytest.raises(ValueError):
        parse_dataset(TEXT + "; 4=abcd")
    with pytest.raises(ValueError):
        parse_dataset("0=15; 1=abcd; 2=" + EXTPAN)
    with pytest.raises(ValueError):
        parse_dataset("x=15; 1=abcd; 2=" + EXTPAN + "; 3=" + NETKEY)


def test_channel_and_pan_bounds() -> None:
    assert check_channel("11") == 11
    assert check_channel("26") == 26
    with pytest.raises(ValueError):
        check_channel("10")
    with pytest.raises(ValueError):
        check_channel("27")
    with pytest.raises(ValueError):
        check_channel("011")
    assert check_pan_id("ABCD") == "abcd"
    with pytest.raises(ValueError):
        check_pan_id("ffff")
    with pytest.raises(ValueError):
        check_pan_id("abc")


def test_extended_pan_and_network_key_lengths() -> None:
    assert check_ext_pan_id(EXTPAN.upper()) == EXTPAN
    assert check_network_key(NETKEY.upper()) == NETKEY
    with pytest.raises(ValueError):
        check_ext_pan_id(EXTPAN[:15])
    with pytest.raises(ValueError):
        check_network_key(NETKEY[:31])
    with pytest.raises(ValueError):
        check_network_key("g" * 32)


def test_digest_is_order_independent_and_binds_channel() -> None:
    forward = parse_dataset(TEXT)
    reverse = parse_dataset("0=15; 1=" + PAN + "; 2=" + EXTPAN + "; 3=" + NETKEY)
    assert dataset_digest(forward) == digest()
    assert dataset_digest(reverse) == digest()
    moved = parse_dataset("3=" + NETKEY + "; 0=16; 2=" + EXTPAN + "; 1=" + PAN)
    assert dataset_digest(moved) != digest()
    assert dataset_digest(moved) == digest(channel="16")


def test_state_machine_and_pipeline() -> None:
    assert commission_state("idle", "join") == "joining"
    assert commission_state("joining", "attach") == "joined"
    assert commission_state("joined", "activate") == "active"
    with pytest.raises(ValueError):
        commission_state("removed", "join")
    with pytest.raises(ValueError):
        commission_state("idle", "attach")
    assert evaluate(TEXT, ctx()) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "digest": digest(),
        "state": "joining",
        "tlv": (3, 0, 2, 1),
    }
    assert evaluate("3=" + NETKEY + "; 0=010; 2=" + EXTPAN + "; 1=" + PAN,
                    ctx()) == held("channel", "bad_channel", "idle", tlv=(3, 0, 2, 1))