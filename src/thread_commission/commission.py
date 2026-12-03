"""Thread commissioning dataset validation and digesting.

A dataset carries four typed TLVs: channel, PAN identifier, extended PAN
identifier and network key.  Values are normalised into canonical text and
digested in type order, so the TLV order never changes the digest.
"""

from __future__ import annotations

import hashlib

TLV_TYPES = (0, 1, 2, 3)
STATES = ("idle", "joining", "joined", "active", "removed")
EVENTS = ("join", "attach", "activate", "remove")
TERMINAL_STATES = ("removed",)
_TRANSITIONS = {
    ("idle", "join"): "joining",
    ("joining", "attach"): "joined",
    ("joined", "activate"): "active",
    ("joined", "remove"): "removed",
    ("active", "remove"): "removed",
}
_HEX = set("0123456789abcdef")
_DIGITS = set("0123456789")
_ERROR = "invalid thread commissioning input"


def _decimal(value, low, high):
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if not value.isascii() or not value.isdigit() or not set(value) <= _DIGITS:
        raise ValueError(_ERROR)
    number = int(value)
    if not low <= number <= high:
        raise ValueError(_ERROR)
    return number


def check_channel(value):
    """Return the channel number from eleven to twenty six without leading zeros."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if len(value) > 1 and value[0] == "0":
        raise ValueError(_ERROR)
    return _decimal(value, 11, 26)


def check_pan_id(value):
    """Return the four digit PAN identifier; all ones is reserved."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.lower()
    if len(text) != 4 or not set(text) <= _HEX:
        raise ValueError(_ERROR)
    if text == "ffff":
        raise ValueError(_ERROR)
    return text


def check_ext_pan_id(value):
    """Return the sixteen digit extended PAN identifier."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.lower()
    if len(text) != 16 or not set(text) <= _HEX:
        raise ValueError(_ERROR)
    return text


def check_network_key(value):
    """Return the thirty two digit network key."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.lower()
    if len(text) != 32 or not set(text) <= _HEX:
        raise ValueError(_ERROR)
    return text


def parse_dataset(text):
    """Parse four typed TLVs; the raw order is preserved for the digest stage."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    pairs = []
    seen = set()
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        type_text, separator, value = part.partition("=")
        type_text = type_text.strip()
        value = value.strip()
        if not separator or not type_text or not value:
            raise ValueError(_ERROR)
        if not type_text.isascii() or not set(type_text) <= _DIGITS:
            raise ValueError(_ERROR)
        number = int(type_text)
        if number not in TLV_TYPES:
            raise ValueError(_ERROR)
        if number in seen:
            raise ValueError(_ERROR)
        seen.add(number)
        pairs.append((number, value))
    if len(pairs) != len(TLV_TYPES):
        raise ValueError(_ERROR)
    return {"tlv": tuple(pairs)}


def _canonical(dataset):
    pairs = dataset["tlv"]
    types = [number for number, _ in pairs]
    if sorted(types) != sorted(TLV_TYPES) or len(set(types)) != len(TLV_TYPES):
        raise ValueError(_ERROR)
    values = {}
    for number, value in pairs:
        if number == 0:
            values[number] = str(check_channel(value))
        elif number == 1:
            values[number] = check_pan_id(value)
        elif number == 2:
            values[number] = check_ext_pan_id(value)
        elif number == 3:
            values[number] = check_network_key(value)
        else:
            raise ValueError(_ERROR)
    return values


def dataset_digest(dataset):
    """Hash the canonical values in ascending type order."""
    if not isinstance(dataset, dict) or "tlv" not in dataset:
        raise ValueError(_ERROR)
    values = _canonical(dataset)
    payload = "|".join(str(number) + ":" + values[number] for number in sorted(values))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def commission_state(state, event):
    """Return the next commissioning state; removed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL_STATES:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk parse, channel, pan, extpan, key, digest and state in order."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "digest": None,
        "state": None,
        "tlv": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        dataset = parse_dataset(text)
    except (ValueError, TypeError):
        return result
    state = ctx.get("state")
    event = ctx.get("event")
    result["state"] = state if isinstance(state, str) else None
    result["tlv"] = tuple(number for number, _ in dataset["tlv"])
    try:
        by_type = dict(dataset["tlv"])
    except (TypeError, ValueError):
        return result
    result["stage"] = "channel"
    result["reason"] = "bad_channel"
    try:
        check_channel(by_type[0])
    except (ValueError, KeyError):
        return result
    result["stage"] = "pan"
    result["reason"] = "bad_pan"
    try:
        check_pan_id(by_type[1])
    except (ValueError, KeyError):
        return result
    result["stage"] = "extpan"
    result["reason"] = "bad_extpan"
    try:
        check_ext_pan_id(by_type[2])
    except (ValueError, KeyError):
        return result
    result["stage"] = "key"
    result["reason"] = "bad_key"
    try:
        check_network_key(by_type[3])
    except (ValueError, KeyError):
        return result
    result["stage"] = "digest"
    result["reason"] = "bad_digest"
    try:
        digest = dataset_digest(dataset)
    except (ValueError, KeyError, TypeError):
        return result
    result["digest"] = digest
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = commission_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result