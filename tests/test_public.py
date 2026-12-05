"""Public tests for the OpenPGP signature suite."""

from __future__ import annotations

import hashlib

import pytest

from pgpsuite import (
    MAX_AGE,
    STAGES,
    canonical_signature,
    check_key,
    check_subpackets,
    digest_of,
    judge_suite,
    parse_signature,
    profile,
    run_suite,
)

NOW = 1_700_000_000
ISSUER = "0123456789ABCDEF"


def subpackets(kinds=(2, 16)):
    return [{"type": kind, "value": "v%d" % kind} for kind in kinds]


def key(algo="eddsa", bits=256, created=NOW - 1_000_000, expires=NOW + 10_000_000):
    return {"algo": algo, "bits": bits, "created": created, "expires": expires}


def packet(
    version=4,
    sig_type="binary",
    pubkey="eddsa",
    hash_name="sha256",
    created=NOW - 3_600,
    expires=86_400,
    issuer=ISSUER,
    subs=None,
    key_material=None,
):
    return {
        "signature": {
            "version": version,
            "type": sig_type,
            "pubkey": pubkey,
            "hash": hash_name,
            "created": created,
            "expires": expires,
            "issuer": issuer,
            "subpackets": subpackets() if subs is None else list(subs),
        },
        "key": key() if key_material is None else dict(key_material),
    }


def staged(raw):
    return check_key(check_subpackets(parse_signature(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["policy"] == "strict"
    assert front["stages"] == list(STAGES)
    assert front["versions"] == [4]
    assert front["required_subpackets"] == [2, 16]
    assert front["min_bits"]["rsa"] == 2048
    assert front["max_age"] == MAX_AGE
    assert canonical_signature({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_signature(packet())
    assert parsed["state"] == "packet" and parsed["stages"] == ["packet"]
    assert digest_of(packet()) == hashlib.sha256(canonical_signature(packet())).hexdigest()
    with pytest.raises(ValueError):
        profile("loose")


def test_packet_envelope_and_subpacket_ladder():
    with pytest.raises(ValueError):
        parse_signature(packet(version=5))
    with pytest.raises(ValueError):
        parse_signature(packet(issuer="0123456789abcde"))
    with pytest.raises(ValueError):
        parse_signature(packet(sig_type="attestation"))
    with pytest.raises(ValueError):
        parse_signature(packet(hash_name="md5"))

    doubled = [{"type": 2, "value": "a"}, {"type": 2, "value": "b"}, {"type": 16, "value": "c"}]
    with pytest.raises(ValueError):
        check_subpackets(parse_signature(packet(subs=doubled)))
    with pytest.raises(ValueError):
        check_subpackets(parse_signature(packet(subs=subpackets((2,)))))
    with pytest.raises(ValueError):
        check_subpackets(parse_signature(packet(subs=subpackets((16, 2)))))

    kept = check_subpackets(parse_signature(packet()))
    assert kept["state"] == "subpackets" and kept["stages"] == list(STAGES[:2])
    assert [item["type"] for item in kept["subpackets"]] == [2, 16]


def test_key_strength_and_validity_window():
    weak = key("rsa", 1024)
    with pytest.raises(ValueError):
        check_key(check_subpackets(parse_signature(packet(pubkey="rsa", key_material=weak))))

    strong = key("rsa", 3072)
    kept = check_key(
        check_subpackets(parse_signature(packet(pubkey="rsa", key_material=strong)))
    )
    assert kept["state"] == "key" and kept["key"]["bits"] == 3072
    assert kept["stages"] == list(STAGES[:3])

    boundary = key("eddsa", 256, created=NOW - 1_000_000, expires=NOW - 3_600)
    with pytest.raises(ValueError):
        check_key(
            check_subpackets(parse_signature(packet(key_material=boundary)))
        )
    late = key("eddsa", 256, created=NOW - 1_000_000, expires=NOW - 4_000)
    with pytest.raises(ValueError):
        check_key(check_subpackets(parse_signature(packet(key_material=late))))
    early = key("eddsa", 256, created=NOW + 5)
    with pytest.raises(ValueError):
        check_key(check_subpackets(parse_signature(packet(key_material=early))))


def test_policy_suite_and_weak_flags():
    legacy = packet(pubkey="ecdsa", hash_name="sha1", key_material=key("ecdsa", 256))
    with pytest.raises(ValueError):
        judge_suite(staged(legacy), "strict", NOW)
    loose = judge_suite(staged(legacy), "relaxed", NOW)
    assert loose["state"] == "judged" and loose["weak"] is True
    assert loose["stages"] == list(STAGES[:4])

    dsa = judge_suite(
        staged(packet(pubkey="dsa", key_material=key("dsa", 2048))), "relaxed", NOW
    )
    assert dsa["weak"] is True

    future = packet(created=NOW + 10, expires=0)
    with pytest.raises(ValueError):
        judge_suite(staged(future), "relaxed", NOW)
    with pytest.raises(ValueError):
        judge_suite(staged(packet(pubkey="eddsa", hash_name="sha384")), "strict", NOW)


def test_refusals_stop_at_their_stage():
    stale = packet(created=NOW - 10_000, expires=100)
    out = run_suite(stale, "relaxed", NOW)
    assert out["state"] == "rejected" and out["stage"] == "policy"
    assert out["stages"] == list(STAGES[:4])
    assert out["issuer"] == "" and out["suite"] == ""

    broken_packet = packet()
    broken_packet["signature"]["version"] = 3
    out = run_suite(broken_packet, "relaxed", NOW)
    assert out["stage"] == "packet" and out["stages"] == ["packet"]

    out = run_suite(packet(subs=subpackets((2,))), "relaxed", NOW)
    assert out["stage"] == "subpackets" and out["stages"] == list(STAGES[:2])

    out = run_suite(packet(key_material=key("rsa", 512)), "relaxed", NOW)
    assert out["stage"] == "key" and out["stages"] == list(STAGES[:3])

    good = run_suite(packet(pubkey="ecdsa", key_material=key("ecdsa", 256)), "strict", NOW)
    assert good["state"] == "published" and good["stages"] == list(STAGES)
    assert good["suite"] == "ecdsa/sha256" and good["weak"] is False