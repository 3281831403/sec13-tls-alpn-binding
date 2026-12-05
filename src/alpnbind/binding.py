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
WINDOW = 8
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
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
    if len(protocols) != len(tuple(protocols)):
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
    for item in offer["alpn"]:
        if item in supported:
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
    named = {}
    for part in parts:
        name, _, value = part.partition("=")
        if name in named or name not in ("ver", "sni", "alpn", "iat"):
            result["reason"] = "malformed_ticket"
            return result
        named[name] = value
    if set(named) != {"ver", "sni", "alpn", "iat"}:
        result["reason"] = "malformed_ticket"
        return result
    if not named["ver"]:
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
    if not hmac.compare_digest(mac[:8], expected[:8]):
        result["reason"] = "bad_mac"
        return result
    issued = int(named["iat"])
    moment = _epoch(now)
    if issued - moment > 300:
        result["reason"] = "ticket_from_future"
        return result
    if moment - issued >= MAX_AGE:
        result["reason"] = "ticket_stale"
        return result
    result.update(state="ok", sni=named["sni"], alpn=named["alpn"], iat=issued)
    return result


def bind_ticket(state, offer, selected):
    """Require the ticket to name the current server name and protocol."""
    result = {"state": "rejected", "reason": "", "binding": ""}
    if offer["sni"] not in state["sni"]:
        result["reason"] = "sni_rebind"
        return result
    if not state["alpn"]:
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
    if len(window) > 4:
        window = window[-4:]
    if nonce in window:
        result["reason"] = "replay"
        return result
    result.update(state="ok", fresh=True)
    return result


def canonical_binding(offer, selected, state):
    """Render the audited binding line for one resumption."""
    return "%s|%s|%s|%d" % (offer["sni"], offer["alpn"][0], state["alpn"], state["iat"])


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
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