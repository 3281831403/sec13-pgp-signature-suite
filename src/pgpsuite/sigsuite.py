"""OpenPGP signature packets: envelope, subpackets, key window and suite policy."""

from __future__ import annotations

import hashlib
import json

ERROR = "signature refused"
STAGES = ("packet", "subpackets", "key", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
VERSIONS = (4,)
SIG_TYPES = ("binary", "text", "standalone", "certification")
KEY_ALGOS = ("rsa", "dsa", "ecdsa", "eddsa")
HASH_ALGOS = ("sha1", "sha224", "sha256", "sha384", "sha512")
STRICT_HASH = ("sha256", "sha384", "sha512")
STRICT_KEYS = ("rsa", "ecdsa", "eddsa")
EDDSA_HASHES = ("sha256", "sha512")
SUBPACKET_TYPES = (2, 3, 9, 11, 16, 21, 22, 27, 28, 33)
REQUIRED_SUBPACKETS = (2, 16)
MAX_SUBPACKETS = 8
MIN_BITS = {"rsa": 2048, "dsa": 2048, "ecdsa": 256, "eddsa": 256}
STRICT_BITS = {"rsa": 3072, "dsa": 3072, "ecdsa": 256, "eddsa": 256}
MAX_AGE = 63_072_000


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _issuer(value):
    text = _text(value, 16)
    if len(text) != 16:
        raise ValueError(ERROR)
    if any(char not in "0123456789ABCDEF" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_signature(raw):
    """Serialize a signature packet into the sorted, compact bytes archives compare."""
    return json.dumps(
        raw, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a signature packet."""
    return hashlib.sha256(canonical_signature(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the suite vocabulary and the packet budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "versions": list(VERSIONS),
        "sig_types": list(SIG_TYPES),
        "key_algos": list(KEY_ALGOS),
        "hash_algos": list(HASH_ALGOS),
        "strict_hashes": list(STRICT_HASH),
        "required_subpackets": list(REQUIRED_SUBPACKETS),
        "max_subpackets": MAX_SUBPACKETS,
        "max_age": MAX_AGE,
        "min_bits": dict(MIN_BITS),
        "stages": list(STAGES),
    }


def parse_signature(raw):
    """Validate the packet envelope and the signature header fields."""
    if not isinstance(raw, dict) or set(raw) != {"signature", "key"}:
        raise ValueError(ERROR)
    sig = raw["signature"]
    if not isinstance(sig, dict):
        raise ValueError(ERROR)
    if set(sig) != {
        "version",
        "type",
        "pubkey",
        "hash",
        "created",
        "expires",
        "issuer",
        "subpackets",
    }:
        raise ValueError(ERROR)
    version = _int(sig["version"], 0, 99)
    if version not in VERSIONS:
        raise ValueError(ERROR)
    sig_type = _text(sig["type"], 16)
    if sig_type not in SIG_TYPES:
        raise ValueError(ERROR)
    pubkey = _text(sig["pubkey"], 8)
    if pubkey not in KEY_ALGOS:
        raise ValueError(ERROR)
    hash_name = _text(sig["hash"], 8)
    if hash_name not in HASH_ALGOS:
        raise ValueError(ERROR)
    created = _int(sig["created"], 0, 10**10)
    expires = _int(sig["expires"], 0, MAX_AGE)
    issuer = _issuer(sig["issuer"])
    if not isinstance(sig["subpackets"], list):
        raise ValueError(ERROR)
    return {
        "state": "packet",
        "stage": "packet",
        "stages": list(STAGES[:1]),
        "version": version,
        "type": sig_type,
        "pubkey": pubkey,
        "hash": hash_name,
        "created": created,
        "expires": expires,
        "issuer": issuer,
        "source": raw,
        "subpackets": [],
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def check_subpackets(state):
    """Check subpacket types, strict ordering and required members."""
    if state.get("state") != "packet":
        return state
    raw = state["source"]["signature"]["subpackets"]
    if not 1 <= len(raw) <= MAX_SUBPACKETS:
        raise ValueError(ERROR)
    entries = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"type", "value"}:
            raise ValueError(ERROR)
        kind = _int(item["type"], 0, 255)
        if kind not in SUBPACKET_TYPES:
            raise ValueError(ERROR)
        entries.append({"type": kind, "value": _text(item["value"], 64)})
    kinds = [item["type"] for item in entries]
    if kinds != sorted(kinds) or len(set(kinds)) != len(kinds):
        raise ValueError(ERROR)
    for required in REQUIRED_SUBPACKETS:
        if required not in kinds:
            raise ValueError(ERROR)
    out = dict(state)
    out["subpackets"] = entries
    out["state"] = "subpackets"
    out["stage"] = "subpackets"
    out["stages"] = list(STAGES[:2])
    return out


def check_key(state):
    """Check the signing key strength and its validity window."""
    if state.get("state") != "subpackets":
        return state
    key = state["source"]["key"]
    if not isinstance(key, dict) or set(key) != {"algo", "bits", "created", "expires"}:
        raise ValueError(ERROR)
    algo = _text(key["algo"], 8)
    if algo not in KEY_ALGOS:
        raise ValueError(ERROR)
    bits = _int(key["bits"], 256, 16384)
    if bits < MIN_BITS[algo]:
        raise ValueError(ERROR)
    created = _int(key["created"], 0, 10**10)
    expires = _int(key["expires"], 0, 10**11)
    if created > state["created"]:
        raise ValueError(ERROR)
    if expires and expires <= created:
        raise ValueError(ERROR)
    if expires and state["created"] >= expires:
        raise ValueError(ERROR)
    out = dict(state)
    out["key"] = {
        "algo": algo,
        "bits": bits,
        "created": created,
        "expires": expires,
    }
    out["state"] = "key"
    out["stage"] = "key"
    out["stages"] = list(STAGES[:3])
    return out


def judge_suite(state, policy=DEFAULT_POLICY, now=0):
    """Judge freshness, hash strength and the key algorithm pairing."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "key":
        return state
    now = _int(now, 0, 10**11)
    created = state["created"]
    expires = state["expires"]
    if now < created:
        raise ValueError(ERROR)
    if now - created > MAX_AGE:
        raise ValueError(ERROR)
    if expires and now >= created + expires:
        raise ValueError(ERROR)
    hash_name = state["hash"]
    pubkey = state["pubkey"]
    bits = state["key"]["bits"]
    if pubkey == "eddsa" and hash_name not in EDDSA_HASHES:
        raise ValueError(ERROR)
    if policy == "strict":
        if hash_name not in STRICT_HASH:
            raise ValueError(ERROR)
        if pubkey not in STRICT_KEYS:
            raise ValueError(ERROR)
        if bits < STRICT_BITS[pubkey]:
            raise ValueError(ERROR)
    # Weak when any of digest strength, algorithm family or bit length is below
    # the strong bar; a strict pass therefore never carries the weak mark.
    weak = (
        hash_name not in STRICT_HASH
        or pubkey == "dsa"
        or bits < STRICT_BITS[pubkey]
    )
    out = dict(state)
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "issuer": "",
        "suite": "",
        "weak": False,
    }


def run_suite(raw, policy=DEFAULT_POLICY, now=0):
    """Walk packet, subpackets, key, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_signature(raw)
    except ValueError:
        return _refuse("packet", "packet_malformed")
    try:
        checked = check_subpackets(parsed)
    except ValueError:
        return _refuse("subpackets", "subpacket_refused")
    try:
        keyed = check_key(checked)
    except ValueError:
        return _refuse("key", "key_refused")
    try:
        judged = judge_suite(keyed, policy, now)
    except ValueError:
        return _refuse("policy", "suite_denied")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "issuer": judged["issuer"],
        "suite": "%s/%s" % (judged["pubkey"], judged["hash"]),
        "weak": judged["weak"],
        "policy": policy,
    }