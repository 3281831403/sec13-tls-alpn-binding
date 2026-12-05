"""Public smoke tests for ALPN negotiation with resumption binding."""

from __future__ import annotations

import calendar
import datetime
import hashlib
import hmac

import pytest

from alpnbind import (
    STAGES,
    bind_ticket,
    canonical_binding,
    check_replay,
    negotiate,
    open_ticket,
    parse_offer,
    select_protocol,
)

NOW = "2026-06-01T00:00:00Z"
NOW_EPOCH = calendar.timegm(datetime.datetime.strptime(NOW, "%Y-%m-%dT%H:%M:%SZ").timetuple())
KEY = "ticket-key"
SNI = "api.example.org"
NONCE = "0123456789abcdef" * 2
SUPPORTED = ("http/1.1", "h2")


def ticket(sni: str = SNI, alpn: str = "h2", iat: int = NOW_EPOCH - 60, ver: str = "1") -> str:
    payload = "ver=%s;sni=%s;alpn=%s;iat=%d" % (ver, sni, alpn, iat)
    mac = hmac.new(KEY.encode(), payload.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return payload.encode("ascii").hex() + "." + mac


RECORD = "sni=%s&alpn=h2,http/1.1&ticket=%s" % (SNI, ticket(alpn="http/1.1"))


def offer(**over):
    base = {"sni": SNI, "alpn": ("h2", "http/1.1"), "ticket": ""}
    base.update(over)
    return base


def test_offer_fields_and_protocol_lists_are_strict() -> None:
    parsed = parse_offer(RECORD)
    assert parsed["sni"] == SNI
    assert parsed["alpn"] == ("h2", "http/1.1")
    assert parsed["ticket"] == ticket(alpn="http/1.1")
    plain = parse_offer("sni=%s&alpn=h2,http/1.1" % SNI)
    assert plain["ticket"] == ""
    for broken in (
        "sni=%s&alpn=h2,h2" % SNI,
        "sni=%s&alpn=h2,,h2" % SNI,
        "sni=%s&alpn=h2&alpn=http/1.1" % SNI,
        "sni=%s&alpn=h2" % SNI + "&realm=x",
        "alpn=h2,http/1.1",
        "sni=%s&alpn=" % SNI,
        "sni=%s&alpn=h2" % SNI.upper(),
        "sni=api.example.org&alpn=h2&=x",
    ):
        with pytest.raises(ValueError):
            parse_offer(broken)


def test_selection_follows_endpoint_preference() -> None:
    parsed = parse_offer(RECORD)
    assert select_protocol(parsed, SUPPORTED)["protocol"] == "http/1.1"
    assert select_protocol(parsed, ("h2", "http/1.1"))["protocol"] == "h2"
    assert select_protocol(parsed, ("h3",))["reason"] == "no_overlap"
    assert select_protocol(parsed, ())["reason"] == "no_policy"
    first = select_protocol(parsed, ("http/1.1", "h2"))
    assert canonical_binding(parsed, first, {"alpn": "h2", "iat": NOW_EPOCH - 60}) == (
        "%s|http/1.1|h2|%d" % (SNI, NOW_EPOCH - 60)
    )


def test_ticket_opens_only_with_version_digest_and_age() -> None:
    opened = open_ticket(ticket(), KEY, NOW)
    assert opened["state"] == "ok"
    assert opened["alpn"] == "h2"
    assert opened["iat"] == NOW_EPOCH - 60
    stale = open_ticket(ticket(iat=NOW_EPOCH - 604800), KEY, NOW)
    assert stale["state"] == "ok"
    assert open_ticket(ticket(iat=NOW_EPOCH - 604801), KEY, NOW)["reason"] == "ticket_stale"
    assert open_ticket(ticket(iat=NOW_EPOCH + 301), KEY, NOW)["reason"] == "ticket_from_future"
    assert open_ticket(ticket(iat=NOW_EPOCH + 300), KEY, NOW)["state"] == "ok"
    assert open_ticket(ticket(ver="2"), KEY, NOW)["reason"] == "bad_version"
    tampered = ticket()
    tampered = tampered[:-1] + ("0" if tampered[-1] != "0" else "1")
    assert open_ticket(tampered, KEY, NOW)["reason"] == "bad_mac"
    assert open_ticket(ticket(), "other-key", NOW)["reason"] == "bad_mac"
    for broken in ("", "abc", ticket() + ".", ticket() + "=", ticket()[:-1]):
        assert open_ticket(broken, KEY, NOW)["reason"] == "malformed_ticket"


def test_binding_requires_same_name_and_protocol() -> None:
    opened = open_ticket(ticket(), KEY, NOW)
    chosen = {"state": "ok", "reason": "", "protocol": "h2"}
    assert bind_ticket(opened, offer(), chosen)["state"] == "ok"
    wide = open_ticket(ticket(sni=SNI + ".evil"), KEY, NOW)
    assert bind_ticket(wide, offer(), chosen)["reason"] == "sni_rebind"
    other = open_ticket(ticket(alpn="http/1.1"), KEY, NOW)
    assert bind_ticket(other, offer(), chosen)["reason"] == "alpn_rebind"
    assert bind_ticket(opened, offer(), chosen)["binding"] == "%s|h2" % SNI
    assert canonical_binding(offer(), chosen, opened) == "%s|h2|h2|%d" % (SNI, NOW_EPOCH - 60)


def test_resumption_walks_every_stage() -> None:
    resumed = negotiate(RECORD, SUPPORTED, KEY, NONCE, [], NOW)
    assert resumed["state"] == "accepted"
    assert resumed["stage"] == "emit"
    assert resumed["stages"] == list(STAGES)
    assert resumed["protocol"] == "http/1.1"
    assert resumed["resumption"] == "resumed"
    assert resumed["binding"] == "%s|http/1.1|http/1.1|%d" % (SNI, NOW_EPOCH - 60)
    assert negotiate(RECORD, SUPPORTED, KEY, NONCE, [], NOW) == resumed
    fresh = negotiate("sni=%s&alpn=h2,http/1.1" % SNI, SUPPORTED, KEY, NONCE, [], NOW)
    assert fresh["resumption"] == "fresh"
    assert fresh["binding"] == ""
    replayed = negotiate(RECORD, SUPPORTED, KEY, NONCE, [NONCE], NOW)
    assert replayed["stage"] == "replay"
    assert replayed["reason"] == "replay"
    assert replayed["stages"] == ["parse", "select", "ticket", "bind", "replay"]
    assert replayed["protocol"] == ""
    assert replayed["binding"] == ""
    assert check_replay(NONCE, [NONCE])["reason"] == "replay"