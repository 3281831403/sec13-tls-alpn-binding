"""ALPN negotiation with a resumption binding check.

A connection offer is an ampersand separated field list carrying the server
name, the protocol list and an optional ticket.  The endpoint picks the first
protocol of its own preference order that the client offered, never the one the
client happened to list first.  A ticket is a hex encoded payload plus a keyed
digest over that payload; the payload names the version, the server name, the
protocol that was agreed when the ticket was issued and the issue time.  A
resumption is legal only when the ticket still carries the same server name and
the same protocol as the current selection, and when its nonce has not been
used inside the replay window.  The walk is parse, select, ticket, bind, replay
and emit; a refusal records the stages it reached and clears the protocol,
binding and nonce it would have published.
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import hmac
import re

ERROR = "invalid protocol negotiation"
STAGES = ("parse", "select", "ticket", "bind", "replay", "emit")
TICKET_VERSION = "1"
MAX_AGE = 604800
FUTURE_TOLERANCE = 300
WINDOW = 8
# Server names are labels made only of lowercase letters, dots and hyphens.
NAME_PATTERN = re.compile(r"[a-z][a-z.-]{0,63}")
ALPN_PATTERN = re.compile(r"[a-z0-9][a-z0-9./-]{0,31}")
NONCE_PATTERN = re.compile(r"[0-9a-f]{32}")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
MAC_PATTERN = re.compile(r"[0-9a-f]{32}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
MAX_RECORD = 8192


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _epoch(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    return calendar.timegm(parsed.timetuple())


def parse_offer(record):
    """Decode one connection offer into its negotiation inputs."""
    body = _text(record, MAX_RECORD)
    fields = {}
    for chunk in body.split("&"):
        if not chunk or "=" not in chunk:
            raise ValueError(ERROR)
        name, _, value = chunk.partition("=")
        if name in fields or name not in ("sni", "alpn", "ticket"):
            raise ValueError(ERROR)
        fields[name] = value
    for name in ("sni", "alpn"):
        if name not in fields:
            raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(fields["sni"]):
        raise ValueError(ERROR)
    protocols = tuple(fields["alpn"].split(","))
    if not 1 <= len(protocols) <= 8:
        raise ValueError(ERROR)
    for item in protocols:
        if not ALPN_PATTERN.fullmatch(item):
            raise ValueError(ERROR)
    if len(protocols) != len(set(protocols)):
        raise ValueError(ERROR)
    return {
        "sni": fields["sni"],
        "alpn": protocols,
        "ticket": fields.get("ticket", ""),
    }


def select_protocol(offer, supported):
    """Choose the endpoint preferred protocol that the client offered."""
    result = {"state": "rejected", "reason": "", "protocol": ""}
    if not isinstance(supported, (list, tuple)) or not supported:
        result["reason"] = "no_policy"
        return result
    # The endpoint's own preference order decides; the client's listing order
    # is only the set of offered protocols.
    offered = set(offer["alpn"])
    for item in supported:
        if item in offered:
            result.update(state="ok", protocol=item)
            return result
    result["reason"] = "no_overlap"
    return result


def open_ticket(ticket, key, now):
    """Open the ticket and confirm its version, digest and age."""
    result = {"state": "rejected", "reason": "", "sni": "", "alpn": "", "iat": 0}
    try:
        body = _text(ticket, MAX_RECORD)
    except (TypeError, ValueError):
        result["reason"] = "malformed_ticket"
        return result
    payload_hex, _, mac = body.partition(".")
    if not payload_hex or not MAC_PATTERN.fullmatch(mac):
        result["reason"] = "malformed_ticket"
        return result
    if len(payload_hex) % 2 or not HEX_PATTERN.fullmatch(payload_hex):
        result["reason"] = "malformed_ticket"
        return result
    try:
        payload = bytes.fromhex(payload_hex).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        result["reason"] = "malformed_ticket"
        return result
    parts = payload.split(";")
    if len(parts) != 4:
        result["reason"] = "malformed_ticket"
        return result
    # The four fields must be complete and appear in the fixed order
    # version, server name, protocol, issue time.
    named = {}
    for part, expected_name in zip(parts, ("ver", "sni", "alpn", "iat")):
        name, sep, value = part.partition("=")
        if sep != "=" or name != expected_name:
            result["reason"] = "malformed_ticket"
            return result
        named[name] = value
    if named["ver"] != TICKET_VERSION:
        result["reason"] = "bad_version"
        return result
    if not NAME_PATTERN.fullmatch(named["sni"]) or not ALPN_PATTERN.fullmatch(named["alpn"]):
        result["reason"] = "malformed_ticket"
        return result
    if not named["iat"].isdigit() or (len(named["iat"]) > 1 and named["iat"][0] == "0"):
        result["reason"] = "malformed_ticket"
        return result
    expected = hmac.new(
        str(key).encode("utf-8"), payload.encode("ascii"), hashlib.sha256
    ).hexdigest()[:32]
    # The full 32-hex digest is compared as one whole string.
    if not hmac.compare_digest(mac, expected):
        result["reason"] = "bad_mac"
        return result
    issued = int(named["iat"])
    moment = _epoch(now)
    if issued - moment > FUTURE_TOLERANCE:
        result["reason"] = "ticket_from_future"
        return result
    # Closed lower bound: exactly seven days old is still valid; one second
    # beyond it is stale.
    if moment - issued > MAX_AGE:
        result["reason"] = "ticket_stale"
        return result
    result.update(state="ok", sni=named["sni"], alpn=named["alpn"], iat=issued)
    return result


def bind_ticket(state, offer, selected):
    """Require the ticket to name the current server name and protocol."""
    result = {"state": "rejected", "reason": "", "binding": ""}
    # Exact equality only: a suffix such as "api.example.org.evil" must not
    # be accepted as the same server name.
    if offer["sni"] != state["sni"]:
        result["reason"] = "sni_rebind"
        return result
    # The ticket protocol must be exactly the protocol negotiated this time;
    # a mismatch means the peer switched protocols on the same ticket.
    if state["alpn"] != selected["protocol"]:
        result["reason"] = "alpn_rebind"
        return result
    result.update(state="ok", binding="%s|%s" % (state["sni"], state["alpn"]))
    return result


def check_replay(nonce, seen):
    """Refuse a nonce that is already inside the replay window."""
    result = {"state": "rejected", "reason": "", "fresh": False}
    if not isinstance(nonce, str) or not NONCE_PATTERN.fullmatch(nonce):
        result["reason"] = "malformed_nonce"
        return result
    if not isinstance(seen, (list, tuple)):
        result["reason"] = "malformed_window"
        return result
    window = list(seen)
    if any(not isinstance(item, str) or not NONCE_PATTERN.fullmatch(item) for item in window):
        result["reason"] = "malformed_window"
        return result
    # The window remembers only the most recent WINDOW nonces; anything older
    # has fallen out and is no longer remembered.
    if len(window) > WINDOW:
        window = window[-WINDOW:]
    if nonce in window:
        result["reason"] = "replay"
        return result
    result.update(state="ok", fresh=True)
    return result


def canonical_binding(offer, selected, state):
    """Render the audit line: server name, negotiated protocol, ticket
    protocol and issue time, in that fixed order."""
    return "%s|%s|%s|%d" % (
        offer["sni"],
        selected["protocol"],
        state["alpn"],
        state["iat"],
    )


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # Stages reached up to and including the segment that refused.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["protocol"] = ""
    result["resumption"] = ""
    result["binding"] = ""
    result["nonce"] = ""
    return result


def negotiate(record, supported, key, nonce, seen, now):
    """Walk parse, select, ticket, bind, replay and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "protocol": "",
        "resumption": "",
        "binding": "",
        "nonce": "",
    }
    try:
        offer = parse_offer(record)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_offer")
    chosen = select_protocol(offer, supported)
    if chosen["state"] != "ok":
        return _reject(result, "select", chosen["reason"])
    if not offer["ticket"]:
        result.update(
            state="accepted",
            stage="emit",
            stages=list(STAGES),
            protocol=chosen["protocol"],
            resumption="fresh",
            binding="",
            nonce="",
        )
        return result
    opened = open_ticket(offer["ticket"], key, now)
    if opened["state"] != "ok":
        return _reject(result, "ticket", opened["reason"])
    bound = bind_ticket(opened, offer, chosen)
    if bound["state"] != "ok":
        return _reject(result, "bind", bound["reason"])
    replay = check_replay(nonce, seen)
    if replay["state"] != "ok":
        return _reject(result, "replay", replay["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        protocol=chosen["protocol"],
        resumption="resumed",
        binding=canonical_binding(offer, chosen, opened),
        nonce=nonce,
    )
    return result