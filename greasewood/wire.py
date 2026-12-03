"""
greasewood.wire — the signed objects that constitute the protocol.

Two are mesh STATE (what a reader trusts):

Credential (CA-signed, §5.1):
  id_pub, wg_pub, addr, hostname, caps, iat, exp → ca_sig covers all of these.
  The only thing the CA ever signs. Expiring (default 30d). Slow path.

NodeRecord (self-signed by id_priv, §5.2):
  id_pub, seq, endpoints, cred (+ optional aliases/reachable) → sig covers all
  of these; hostname lives inside cred.
  Carries the full credential so any reader can verify without talking to the CA.
  Fast path — a node re-signs when its endpoints/links change, no CA involvement.

Two are self-signed REQUESTS to the anchor (proof of id_priv possession +
nonce/ts against replay): RenewRequest (renew a credential) and CertRequest
(issue a TLS leaf cert). Enrollment itself is out of band over the transient
WireGuard "door" (`gw invite` / `gw join`, see greasewood.door /
greasewood.enroll); the control plane has no network-reachable enroll endpoint.

Canonical signing form for all four: json.dumps(sort_keys=True,
separators=(",", ":")) — the exact bytes a signature covers, so any second
implementation must reproduce them. Binary fields (keys, sigs) are base64.
"""
from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
from dataclasses import dataclass, field, replace
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .keys import host_bits

_UTC = dt.timezone.utc


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _b64d(s: str) -> bytes:
    return base64.b64decode(s)


def _b64d_key(s: str, field: str) -> bytes:
    """Decode a base64 public key and require 32 bytes, so a wrong-length key is
    a clean ValueError at the parse boundary (the control-plane handlers map that
    to a 400) rather than a crypto failure surfacing as a 500 deep in verify()."""
    raw = base64.b64decode(s)
    if len(raw) != 32:
        raise ValueError(f"{field} must be a 32-byte key (got {len(raw)} bytes)")
    return raw


def _canonical(d: dict) -> bytes:
    """Deterministic JSON — the bytes that signatures cover."""
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def _is_hex(s, n: int) -> bool:
    return (isinstance(s, str) and len(s) == n
            and all(c in "0123456789abcdef" for c in s))


def _b64_len(s, n: int) -> bool:
    """Strict: s is base64 for exactly n bytes."""
    if not isinstance(s, str):
        return False
    try:
        return len(base64.b64decode(s, validate=True)) == n
    except (ValueError, TypeError):
        return False


def _kem_pub_field(v) -> str:
    from .pq import KEM_PUB_LEN
    return v if _b64_len(v, KEM_PUB_LEN) else ""


def _kem_cts_field(v) -> dict:
    """Sanitize a gossiped kem_cts map: well-formed entries only, capped, so a
    hostile record can't inflate the directory or smuggle odd types past the
    readers."""
    from .pq import KEM_CT_LEN, MAX_KEM_PEERS
    out: dict = {}
    if not isinstance(v, dict):
        return out
    for k in sorted(k for k in v if isinstance(k, str))[:MAX_KEM_PEERS]:
        e = v[k]
        if not (_is_hex(k, 64) and isinstance(e, dict)):
            continue
        if _is_hex(e.get("pk"), 16) and _b64_len(e.get("ct"), KEM_CT_LEN):
            out[k] = {"pk": e["pk"], "ct": e["ct"]}
    return out


def _kem_marks_field(v) -> dict:
    from .pq import MAX_KEM_PEERS
    out: dict = {}
    if not isinstance(v, dict):
        return out
    for k in sorted(k for k in v if isinstance(k, str))[:MAX_KEM_PEERS]:
        if _is_hex(k, 64) and _is_hex(v[k], 16):
            out[k] = v[k]
    return out


def enroll_pop_body(id_pub: bytes, wg_pub: bytes, hostname: str) -> bytes:
    """Canonical bytes a joiner self-signs with id_priv at door enrollment, to
    PROVE it holds the private key for the id_pub it presents (proof-of-
    possession). The door seed authorizes *that someone* may enroll; this binds
    the enrollment to an identity the joiner actually controls. Binding id_pub ↔
    wg_pub ↔ hostname means a token holder cannot enroll under another node's
    public id_pub (it lacks that id_priv), nor replay a captured signature with a
    different wg_pub. ONE definition, imported by both `gw join` (signer) and the
    enroll server (verifier) so the two can never drift."""
    return _canonical({
        "hostname": hostname or "",
        "id_pub": _b64e(id_pub),
        "wg_pub": _b64e(wg_pub),
    })


def _ts(t: dt.datetime) -> str:
    """RFC 3339 UTC, second precision. Microseconds would produce different
    canonical bytes depending on how the timestamp was constructed."""
    return t.astimezone(_UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _str(value: Any, field: str) -> str:
    """A field that must be a string. Same discipline as _parse_ts: reject a
    hostile/wrong JSON type HERE with a clean ValueError, so it becomes a 400
    at the network boundary instead of a str-method AttributeError or a
    sorted() TypeError deep in verification (an unhandled 500)."""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string, got {type(value).__name__}")
    return value


def _str_list(value: Any, field: str) -> list[str]:
    """A field that must be a list of strings (caps, SANs, endpoints, aliases).
    Guards the sorted()/endswith() paths that would otherwise raise TypeError/
    AttributeError on `[1, 2]` or a bare scalar — see _str."""
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError(f"{field} must be a list of strings")
    return list(value)


def _parse_ts(s: str) -> dt.datetime:
    if not isinstance(s, str):
        # A non-string (e.g. JSON null/number) would raise AttributeError on
        # .replace below — a 500. Normalize to the clean ValueError → 400 path.
        raise ValueError(f"timestamp must be an RFC 3339 string, got {type(s).__name__}")
    t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    if t.tzinfo is None:
        # Reject here, at parse: a naive timestamp survives until the skew
        # check compares it against an aware clock and raises TypeError — an
        # unhandled 500 instead of the clean ValueError → 400 path.
        raise ValueError(f"timestamp {s!r} lacks a timezone (want RFC 3339, e.g. ...Z)")
    return t


# ---------------------------------------------------------------------------
# Credential
# ---------------------------------------------------------------------------

@dataclass
class Credential:
    id_pub: bytes        # 32-byte Ed25519 public key
    wg_pub: bytes        # 32-byte X25519 public key
    addr: str            # overlay IPv6 address
    hostname: str        # CA-attested mesh hostname (§ level-b)
    caps: list[str]
    iat: dt.datetime
    exp: dt.datetime
    ca_sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        """The dict that ca_sig covers. Order is irrelevant (sort_keys=True)."""
        return {
            "addr": self.addr,
            "caps": sorted(self.caps),
            "exp": _ts(self.exp),
            "hostname": self.hostname,
            "iat": _ts(self.iat),
            "id_pub": _b64e(self.id_pub),
            "wg_pub": _b64e(self.wg_pub),
        }

    def sign(self, ca_priv: Ed25519PrivateKey) -> "Credential":
        sig = ca_priv.sign(_canonical(self._body_dict()))
        return replace(self, ca_sig=sig)

    def verify(self, ca_pubs: list[bytes], allow_expired: bool = False) -> None:
        """
        Verify CA signature against the trusted set and check expiry.
        ca_pubs is a list of raw 32-byte Ed25519 public keys.
        The set (not a single key) is what lets you re-root: trust old + new
        CA during a migration overlap.
        Raises ValueError on any failure.

        `allow_expired` skips ONLY the expiry check (the CA signature is always
        required). It exists for the ANCHOR's recertification path: expiry means
        "this node must re-check-in with the anchor", not "permanently dead", so
        the anchor admits an expired-but-otherwise-valid node long enough to
        renew it. Revocation — the actual kill switch — is enforced separately
        (see NodeRecord.verify), and peers never pass allow_expired, so a stale
        node stays out of the mesh until it recertifies.
        """
        body = _canonical(self._body_dict())
        for raw_pub in ca_pubs:
            pub = Ed25519PublicKey.from_public_bytes(raw_pub)
            try:
                pub.verify(self.ca_sig, body)
            except InvalidSignature:
                continue
            # Signature valid — now check expiry (unless the anchor is recertifying).
            if not allow_expired and dt.datetime.now(_UTC) >= self.exp:
                raise ValueError(f"credential expired at {self.exp}")
            return
        raise ValueError("no trusted CA signature found")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["ca_sig"] = _b64e(self.ca_sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Credential":
        return cls(
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            wg_pub=_b64d_key(d["wg_pub"], "wg_pub"),
            addr=_str(d["addr"], "addr"),
            hostname=_str(d["hostname"], "hostname"),
            caps=_str_list(d["caps"], "caps"),
            iat=_parse_ts(d["iat"]),
            exp=_parse_ts(d["exp"]),
            ca_sig=_b64d(d["ca_sig"]),
        )


# ---------------------------------------------------------------------------
# NodeRecord
# ---------------------------------------------------------------------------

@dataclass
class NodeRecord:
    id_pub: bytes        # 32-byte Ed25519 public key
    seq: int             # monotonic; merge takes highest per id_pub
    endpoints: list[str] # ["[v6addr]:port", ...]
    cred: Credential
    aliases: list[str] = field(default_factory=list)
    # Overlay addresses this node currently has a LIVE link to (recent handshake,
    # not backed off). Self-observed, rate-limited, optional (omitted from the
    # signed body when empty — same shape as aliases, so old/new records
    # interop). Rides the existing directory sync so `gw watch` can render
    # fleet-wide per-segment connectivity without any new channel.
    reachable: list[str] = field(default_factory=list)
    # Legacy anchor-relay flag, kept for wire-format compatibility. It is now a
    # no-op: no node acts on it. Omitted from the signed body when False, so an
    # old/new record still interops and the signed bytes don't churn.
    relay: bool = False
    # Running greasewood version, self-asserted for `gw watch` fleet version
    # visibility. NOT covered by the self-signature (omitted from _body_dict) so
    # mixed-version fleets interoperate while the new column still works. Omitted
    # from the wire when empty; a tampered version only affects display.
    version: str = ""
    # This daemon follows `gw upgrade-all` announcements: the config flag,
    # qualified by the auto path's scope (Linux + pipx-managed install — see
    # upgrade.auto_upgrade_active). Self-asserted display field exactly like
    # `version`: NOT covered by the self-signature (omitted from _body_dict)
    # and omitted from the wire when False, so old/new records interop and a
    # tampered flag only affects what `gw watch` shows.
    auto_upgrade: bool = False
    # PQ secret epochs this node holds (greasewood.pq) — which group secrets
    # it can derive WireGuard preshared keys from. A pair enables its PSK only
    # when BOTH records advertise a common epoch. Unsigned like `version`
    # (omitted from _body_dict, omitted from the wire when empty) so mixed
    # fleets interop; tampering it can only DELAY a pair's PSK (keep the link
    # classical), which an attacker able to tamper signed gossip could do
    # less visibly by dropping records — see security.md.
    pq_epochs: list[int] = field(default_factory=list)
    # Per-pair ML-KEM-768 layer (greasewood.pq phase 2) — all three unsigned
    # display-style fields exactly like pq_epochs, so mixed fleets interop:
    #   kem_pub   — this node's ML-KEM-768 encapsulation key (b64, 1184 B);
    #               empty when the runtime lacks ML-KEM.
    #   kem_cts   — ciphertexts this node (as the lower-id encapsulator of a
    #               pair) addressed to peers: {peer_id_hex: {"pk": <fp of the
    #               peer key used>, "ct": <b64 1088 B>}}.
    #   kem_marks — readiness marks: {peer_id_hex: <16-hex hash of the pair
    #               PSK this node derived>}. A pair enables its KEM PSK only
    #               when both records carry MATCHING marks for each other.
    # Tampering any of them can only keep a pair on its previous layer (the
    # mark gate fails); it can never produce a key either real end accepts —
    # see security.md.
    kem_pub: str = ""
    kem_cts: dict = field(default_factory=dict)
    kem_marks: dict = field(default_factory=dict)
    # Underlay address families this node can ORIGINATE from ([4], [6], [4, 6]).
    # Self-observed and self-asserted; a node behind NAT advertises no endpoint
    # at all, so "it can't be dialled" says nothing about whether IT can dial US.
    # Like `version`, NOT covered by the self-signature (omitted from _body_dict)
    # so mixed-version fleets interoperate; empty means "unknown". This is an
    # unsigned display field used for diagnostics.
    families: list[int] = field(default_factory=list)
    sig: bytes = field(default=b"", repr=False)

    @property
    def hostname(self) -> str:
        """The mesh hostname, from the CA-signed credential (§ level-b). Not a
        separate field, so it can't be self-asserted independently of the CA."""
        return self.cred.hostname

    def _body_dict(self) -> dict[str, Any]:
        d = {
            "cred": self.cred.to_dict(),
            "endpoints": self.endpoints,
            "id_pub": _b64e(self.id_pub),
            "seq": self.seq,
        }
        # Extra service names the node publishes, as bare labels under its OWN
        # mesh name (readers expand <label>.<attested-name>, so a node can only
        # name things in its own namespace). Omitted when empty so an
        # ordinary record's wire form is unchanged.
        if self.aliases:
            d["aliases"] = sorted(self.aliases)
        if self.reachable:                       # live link set (optional)
            d["reachable"] = sorted(self.reachable)
        if self.relay:                           # legacy no-op flag (optional)
            d["relay"] = True          # legacy no-op, kept for wire-format compatibility
        return d

    def sign(self, id_priv: Ed25519PrivateKey) -> "NodeRecord":
        sig = id_priv.sign(_canonical(self._body_dict()))
        return replace(self, sig=sig)

    def verify_structural(self) -> None:
        """
        CA- and clock-independent integrity checks: self-signature, addr
        derivation, and id_pub/credential consistency. These hold for any
        genuine record regardless of which CA is currently trusted or what the
        clock says, so they are the right gate for accepting a record into the
        directory/cache (directory.merge). A forged record fails here because
        the attacker lacks the victim's id_priv — which is what stops a bad
        directory response from shadowing a real record with a high-seq fake.
        Raises ValueError on any failure.
        """
        # Self-signature (step 3)
        body = _canonical(self._body_dict())
        pub = Ed25519PublicKey.from_public_bytes(self.id_pub)
        try:
            pub.verify(self.sig, body)
        except InvalidSignature:
            raise ValueError("invalid self-signature")

        # addr must derive from id_pub (step 4) — prefix-agnostic: bind only the
        # 64-bit HOST portion to the identity (that's the self-certifying part).
        # The network /64 is attested by the CA signature, so different fleets
        # can use different prefixes and a cred stays verifiable.
        try:
            addr_host = ipaddress.IPv6Address(self.cred.addr).packed[8:]
        except (ValueError, ipaddress.AddressValueError):
            raise ValueError(f"credential addr is not a valid IPv6 address: {self.cred.addr!r}")
        if addr_host != host_bits(self.id_pub):
            raise ValueError(
                f"addr host portion of {self.cred.addr} not derived from id_pub"
            )

        # id_pub in record must match id_pub in credential
        if self.id_pub != self.cred.id_pub:
            raise ValueError("id_pub in record does not match id_pub in credential")

    def verify(self, ca_pubs: list[bytes], revoked: set[str],
               allow_expired: bool = False) -> None:
        """
        Full record verification — steps 1–5 of the reconcile loop (§7).
        Step 6 (authorization policy) is done by the caller with local caps.
        Raises ValueError on any failure.

        `allow_expired` relaxes ONLY the expiry check (the anchor's recert path);
        the CA signature, structural checks, and REVOCATION are always enforced.
        So an expired node can be admitted by the anchor to renew, but a revoked
        one never is.
        """
        # Steps 1+2: CA signature + expiry (expiry waived only for anchor recert)
        self.cred.verify(ca_pubs, allow_expired=allow_expired)

        # Steps 3+4 + id_pub/cred consistency
        self.verify_structural()

        # Step 5: not on revoke list — the kill switch, never waived
        if self.id_pub.hex() in revoked:
            raise ValueError("node is revoked")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["sig"] = _b64e(self.sig)
        if self.version:
            d["version"] = self.version
        if self.auto_upgrade:
            d["auto_upgrade"] = True
        if self.pq_epochs:
            d["pq_epochs"] = sorted(self.pq_epochs)
        if self.kem_pub:
            d["kem_pub"] = self.kem_pub
        if self.kem_cts:
            d["kem_cts"] = {k: self.kem_cts[k] for k in sorted(self.kem_cts)}
        if self.kem_marks:
            d["kem_marks"] = {k: self.kem_marks[k] for k in sorted(self.kem_marks)}
        if self.families:
            d["families"] = sorted(self.families)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "NodeRecord":
        return cls(
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            seq=d["seq"],
            endpoints=_str_list(d["endpoints"], "endpoints"),
            cred=Credential.from_dict(d["cred"]),
            aliases=_str_list(d.get("aliases", []), "aliases"),
            reachable=_str_list(d.get("reachable", []), "reachable"),
            relay=bool(d.get("relay", False)),
            version=_str(d.get("version", ""), "version"),
            auto_upgrade=bool(d.get("auto_upgrade", False)),
            # Positive ints only, newest MAX_EPOCHS — a hostile record can't
            # inflate the field or smuggle non-ints past the sorted() paths.
            pq_epochs=sorted({int(e) for e in d.get("pq_epochs", [])
                              if isinstance(e, int) and not isinstance(e, bool)
                              and 0 < e < 2 ** 32})[-16:],
            kem_pub=_kem_pub_field(d.get("kem_pub", "")),
            kem_cts=_kem_cts_field(d.get("kem_cts")),
            kem_marks=_kem_marks_field(d.get("kem_marks")),
            families=sorted({int(f) for f in d.get("families", []) if f in (4, 6)}),
            sig=_b64d(d["sig"]),
        )


# ---------------------------------------------------------------------------
# Renewal request
# ---------------------------------------------------------------------------

@dataclass
class RenewRequest:
    """
    Sent by a node at ~half its credential TTL to renew (§10.3).
    id_priv possession is the authentication — no separate session credential.
    nonce prevents replay within the timestamp skew window.
    wg_pub may differ from the current one (free operational-key rotation).
    hostname, when set, requests a rename (`gw rename`): the anchor re-issues under
    the new name, enforcing uniqueness. It is omitted from the signed body when
    empty, so an ordinary renewal produces exactly the pre-rename wire form.
    """
    id_pub: bytes
    wg_pub: bytes
    nonce: str
    ts: dt.datetime
    hostname: str = ""
    sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        d = {
            "id_pub": _b64e(self.id_pub),
            "nonce": self.nonce,
            "ts": _ts(self.ts),
            "wg_pub": _b64e(self.wg_pub),
        }
        if self.hostname:
            d["hostname"] = self.hostname
        return d

    def sign(self, id_priv: Ed25519PrivateKey) -> "RenewRequest":
        sig = id_priv.sign(_canonical(self._body_dict()))
        return replace(self, sig=sig)

    def verify_self_sig(self) -> None:
        body = _canonical(self._body_dict())
        pub = Ed25519PublicKey.from_public_bytes(self.id_pub)
        try:
            pub.verify(self.sig, body)
        except InvalidSignature:
            raise ValueError("invalid renewal self-signature")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["sig"] = _b64e(self.sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "RenewRequest":
        return cls(
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            wg_pub=_b64d_key(d["wg_pub"], "wg_pub"),
            nonce=d["nonce"],
            ts=_parse_ts(d["ts"]),
            hostname=d.get("hostname", ""),
            sig=_b64d(d["sig"]),
        )


@dataclass
class LeaveRequest:
    """
    Sent by a node that is VOLUNTARILY departing the mesh (`gw leave`). The
    anchor forgets it — registry entry gone (the hostname frees immediately,
    renewals refuse naturally) and its record dropped from the directory —
    with no operator action on the anchor at all.

    id_priv possession is the authentication, exactly like RenewRequest: only
    the node itself can remove itself. nonce prevents replay within the
    timestamp skew window (a captured leave must not be re-sendable later to
    knock a node off after it rejoined).

    Deliberately NOT a revocation: the departing credential stays valid until
    its expiry, the same bound revocation itself has fleet-wide — and the node
    is cooperating (it tears its own side down first), so nothing keeps using
    it. The id can re-enroll later with a fresh invite.
    """
    id_pub: bytes
    nonce: str
    ts: dt.datetime
    sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        return {
            "id_pub": _b64e(self.id_pub),
            "nonce": self.nonce,
            "ts": _ts(self.ts),
        }

    def sign(self, id_priv: Ed25519PrivateKey) -> "LeaveRequest":
        sig = id_priv.sign(_canonical(self._body_dict()))
        return replace(self, sig=sig)

    def verify_self_sig(self) -> None:
        body = _canonical(self._body_dict())
        pub = Ed25519PublicKey.from_public_bytes(self.id_pub)
        try:
            pub.verify(self.sig, body)
        except InvalidSignature:
            raise ValueError("invalid leave self-signature")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["sig"] = _b64e(self.sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "LeaveRequest":
        return cls(
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            nonce=_str(d["nonce"], "nonce"),
            ts=_parse_ts(d["ts"]),
            sig=_b64d(d["sig"]),
        )


# ---------------------------------------------------------------------------
# EndpointAttestation — a peer's testimony that an endpoint actually works
# ---------------------------------------------------------------------------

@dataclass
class EndpointAttestation:
    """One node's testimony: "my live WireGuard tunnel to `subject` currently
    rides `endpoint`" — signed by the ATTESTER's identity key, derived from
    nothing but its own kernel state (a fresh handshake and the endpoint
    `wg show` reports for that peer).

    This is what turns advertised endpoints from claims into verified facts.
    Advertisement is self-asserted and heuristic — the field has produced a
    VM-internal ULA and a VPN's shared /128, both of which LOOKED fine and
    were unreachable — while an attestation is ground truth: packets flowed.
    Consumers compare the two: an advertised endpoint no peer confirms is a
    mirage warning in `gw watch`; the address peers DO confirm is displayed
    beside it.

    Trust: an attestation is testimony about REACHABILITY only — it never
    feeds issuance or policy, so a lying member can at worst distort a
    diagnostic display. The self-signature stops impersonation of the
    attester; freshness bounds (ts) age testimony out; latest-per-
    (attester, subject) merge keeps the log bounded by mesh size squared."""
    attester: bytes      # who observed (32-byte Ed25519 pub)
    subject: bytes       # whose endpoint worked
    endpoint: str        # as wg reports it: "[v6]:port" or "v4:port"
    ts: dt.datetime
    sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        return {
            "attest": "endpoint",       # domain separation from other id-signed bodies
            "attester": _b64e(self.attester),
            "endpoint": self.endpoint,
            "subject": _b64e(self.subject),
            "ts": _ts(self.ts),
        }

    def sign(self, id_priv: Ed25519PrivateKey) -> "EndpointAttestation":
        sig = id_priv.sign(_canonical(self._body_dict()))
        return replace(self, sig=sig)

    def verify_self_sig(self) -> None:
        body = _canonical(self._body_dict())
        pub = Ed25519PublicKey.from_public_bytes(self.attester)
        try:
            pub.verify(self.sig, body)
        except InvalidSignature:
            raise ValueError("invalid endpoint-attestation signature")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["sig"] = _b64e(self.sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "EndpointAttestation":
        if _str(d.get("attest", ""), "attest") != "endpoint":
            raise ValueError("not an endpoint attestation")
        return cls(
            attester=_b64d_key(d["attester"], "attester"),
            subject=_b64d_key(d["subject"], "subject"),
            endpoint=_str(d["endpoint"], "endpoint"),
            ts=_parse_ts(d["ts"]),
            sig=_b64d(d["sig"]),
        )


# ---------------------------------------------------------------------------
# AnchorClaimRequest — a node collecting an anchor-file offer sealed to it
# ---------------------------------------------------------------------------

@dataclass
class AnchorClaimRequest:
    """Sent by a node to POST /anchor-claim to collect an anchor-file offer a
    holder minted FOR IT (`gw anchor offer <name>` → `gw anchor adopt`).

    id_priv possession authenticates the claimant (the RenewRequest
    discipline: self-signature + nonce + skew-bounded ts). The response is
    useless to anyone else regardless — the offer is sealed to the target's
    WireGuard key — so this signature mainly lets the holder refuse to serve
    (and single-use-consume) the ciphertext for anyone but the intended node.

    The body carries a fixed "claim": "anchor" field as DOMAIN SEPARATION:
    LeaveRequest signs the same (id_pub, nonce, ts) shape, and without a
    distinguishing field the two would produce identical canonical bytes — a
    captured leave signature would verify as a claim and vice versa."""
    id_pub: bytes
    nonce: str
    ts: dt.datetime
    sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        return {
            "claim": "anchor",
            "id_pub": _b64e(self.id_pub),
            "nonce": self.nonce,
            "ts": _ts(self.ts),
        }

    def sign(self, id_priv: Ed25519PrivateKey) -> "AnchorClaimRequest":
        sig = id_priv.sign(_canonical(self._body_dict()))
        return replace(self, sig=sig)

    def verify_self_sig(self) -> None:
        body = _canonical(self._body_dict())
        pub = Ed25519PublicKey.from_public_bytes(self.id_pub)
        try:
            pub.verify(self.sig, body)
        except InvalidSignature:
            raise ValueError("invalid anchor-claim self-signature")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["sig"] = _b64e(self.sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "AnchorClaimRequest":
        if _str(d.get("claim", ""), "claim") != "anchor":
            raise ValueError("not an anchor claim")
        return cls(
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            nonce=_str(d["nonce"], "nonce"),
            ts=_parse_ts(d["ts"]),
            sig=_b64d(d["sig"]),
        )


# ---------------------------------------------------------------------------
# AnchorStatement — a CA-signed membership decision, replicated like records
# ---------------------------------------------------------------------------

# The statement kinds and their merge semantics (see statements.StatementLog):
#   revoke    — permanent exclusion of an identity. Monotone set-union: once
#               any holder has seen a revoke for an id, it stays revoked
#               (there is no unrevoke, same as revoked.json before it).
#   tombstone — this id's CURRENT membership ended (a leave, or the stale
#               sweep). Kills records whose credential was issued AT OR BEFORE
#               ts and frees the hostname — but a re-enrollment mints a fresh
#               credential with iat > ts, which the tombstone does not touch,
#               so departed ids can return. Latest ts wins per id.
#   setcaps   — the operator changed this node's caps (set-roles/set-caps).
#               Applied by whichever holder serves the node's next renewal.
#               Latest ts wins per id.
#   upgrade   — the operator announced a release for the fleet to install
#               (gw upgrade-all). Subject id is the announcing CA's own pub;
#               the payload pins version + the release tarball's sha256, so
#               the signal can only ever name a specific published artifact.
#               Latest ts wins; nodes act only when opted in (auto_upgrade).
STATEMENT_KINDS = ("revoke", "tombstone", "setcaps", "upgrade")


@dataclass
class AnchorStatement:
    """One CA-signed membership decision — the replicated replacement for the
    anchor's private registry mutations.

    With a single anchor machine, revoking, dropping, or re-capping a node was
    a local file edit (revoked.json, deleting nodes/<id>.json, rewriting its
    caps). With the anchor FILE model — any node holding the anchor file may
    perform anchor duties, several at once — those decisions must reach every
    holder, so they become signed statements that ride the same directory
    gossip as NodeRecords. The CA signature is what lets any node relay them:
    a statement is as unforgeable in transit as a credential.

    `ts` is the deciding holder's clock at minting; per-(kind, id) latest-ts
    wins on merge. Two holders deciding about the same id at the same moment
    is the accepted race of the active/active design — both statements are
    individually authentic, the later one prevails everywhere, and both remain
    in the audit trail."""
    kind: str            # one of STATEMENT_KINDS
    id_pub: bytes        # the subject identity
    ts: dt.datetime      # when the decision was made (merge order)
    caps: list[str] = field(default_factory=list)   # setcaps payload; else []
    hostname: str = ""   # informational (audit/narrate); not load-bearing
    # upgrade payload ({"version": ..., "sha256": ...}); {} for other kinds
    upgrade: dict = field(default_factory=dict)
    ca_sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        d = {
            "caps": sorted(self.caps),
            "hostname": self.hostname,
            "id_pub": _b64e(self.id_pub),
            "kind": self.kind,
            "ts": _ts(self.ts),
        }
        # Only when present, so every statement signed before the field
        # existed keeps its exact signed body (and its valid signature).
        if self.upgrade:
            d["upgrade"] = {k: self.upgrade[k] for k in sorted(self.upgrade)}
        return d

    def sign(self, ca_priv: Ed25519PrivateKey) -> "AnchorStatement":
        sig = ca_priv.sign(_canonical(self._body_dict()))
        return replace(self, ca_sig=sig)

    def verify(self, ca_pubs: list[bytes]) -> None:
        """Verify the CA signature against the trusted set. No expiry: a
        statement is a decision, not a lease — its lifetime is governed by the
        StatementLog's pruning rules, not by wall-clock validity (a revoke
        must never lapse because time passed). Raises ValueError."""
        if self.kind not in STATEMENT_KINDS:
            raise ValueError(f"unknown statement kind {self.kind!r}")
        body = _canonical(self._body_dict())
        for raw_pub in ca_pubs:
            pub = Ed25519PublicKey.from_public_bytes(raw_pub)
            try:
                pub.verify(self.ca_sig, body)
                return
            except InvalidSignature:
                continue
        raise ValueError("statement has no trusted CA signature")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["ca_sig"] = _b64e(self.ca_sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "AnchorStatement":
        kind = _str(d["kind"], "kind")
        if kind not in STATEMENT_KINDS:
            # Reject unknown kinds at the parse boundary: a future kind this
            # version doesn't understand must not be half-processed (merged,
            # persisted, re-served) with its semantics silently ignored.
            raise ValueError(f"unknown statement kind {kind!r}")
        upgrade = d.get("upgrade", {})
        if not isinstance(upgrade, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in upgrade.items()):
            raise ValueError("upgrade payload must be a str->str object")
        if kind == "upgrade" and not (upgrade.get("version")
                                      and upgrade.get("sha256")):
            raise ValueError("upgrade statement needs version + sha256")
        return cls(
            kind=kind,
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            ts=_parse_ts(d["ts"]),
            caps=_str_list(d.get("caps", []), "caps"),
            hostname=_str(d.get("hostname", ""), "hostname"),
            upgrade=dict(upgrade),
            ca_sig=_b64d(d["ca_sig"]),
        )


# ---------------------------------------------------------------------------
# CertRequest — a node asking the anchor for an x509 TLS cert (§12)
# ---------------------------------------------------------------------------

@dataclass
class CertRequest:
    """
    Sent by an enrolled node to the anchor to obtain an x509 TLS certificate for a
    local service. id_priv possession authenticates the requester (same model
    as RenewRequest); the leaf private key never leaves the node — only leaf_pub
    is sent. nonce + ts bound replay.
    """
    id_pub: bytes        # requesting node identity (Ed25519, 32 bytes)
    leaf_pub: bytes      # the service's TLS public key (Ed25519, 32 bytes)
    cn: str              # subject common name
    dns: list[str]       # requested DNS SANs
    ips: list[str]       # requested IP SANs
    nonce: str
    ts: dt.datetime
    sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        return {
            "cn": self.cn,
            "dns": self.dns,
            "id_pub": _b64e(self.id_pub),
            "ips": self.ips,
            "leaf_pub": _b64e(self.leaf_pub),
            "nonce": self.nonce,
            "ts": _ts(self.ts),
        }

    def sign(self, id_priv: Ed25519PrivateKey) -> "CertRequest":
        sig = id_priv.sign(_canonical(self._body_dict()))
        return replace(self, sig=sig)

    def verify_self_sig(self) -> None:
        pub = Ed25519PublicKey.from_public_bytes(self.id_pub)
        try:
            pub.verify(self.sig, _canonical(self._body_dict()))
        except InvalidSignature:
            raise ValueError("invalid cert-request self-signature")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["sig"] = _b64e(self.sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "CertRequest":
        return cls(
            id_pub=_b64d_key(d["id_pub"], "id_pub"),
            leaf_pub=_b64d_key(d["leaf_pub"], "leaf_pub"),
            cn=_str(d["cn"], "cn"),
            # dns/ips are ALWAYS in the signed body (unlike aliases/reachable,
            # which .get() signals as omitted-when-empty) — so index, don't .get.
            dns=_str_list(d["dns"], "dns"),
            ips=_str_list(d["ips"], "ips"),
            nonce=_str(d["nonce"], "nonce"),
            ts=_parse_ts(d["ts"]),
            sig=_b64d(d["sig"]),
        )

# ---------------------------------------------------------------------------
# GrantTable — the mesh's access policy (§ roles & grants)
# ---------------------------------------------------------------------------

def _validate_grant(g: dict, i: int) -> dict:
    """Normalize + validate one [[grant]] record. Allow-only by construction:
    there is no action/deny field to validate — a deny rule is not expressible.
    Unknown keys are a hard error (catches typos like `form =` before they
    silently change the fleet's topology)."""
    if not isinstance(g, dict):
        raise ValueError(f"grant #{i}: must be a table of from/to/ports")
    unknown = set(g) - {"from", "to", "ports", "relay"}
    if unknown:
        raise ValueError(f"grant #{i}: unknown key(s) {sorted(unknown)} "
                         f"(allowed: from, to, ports, relay)")
    src = _str_list(g.get("from"), f"grant #{i} from")
    dst = _str_list(g.get("to"), f"grant #{i} to")
    ports = _str_list(g.get("ports", ["*"]), f"grant #{i} ports")
    # relay is kept for backward compatibility with old grants.toml/policy.json
    # files but is now ignored. It is still validated as a bool so that old
    # signed tables continue to parse and verify.
    relay = g.get("relay", False)
    if not isinstance(relay, bool):
        raise ValueError(f"grant #{i}: relay must be true or false, "
                         f"not {relay!r}")
    if not src or not dst:
        raise ValueError(f"grant #{i}: from and to must be non-empty")
    # Entry vocabulary: '*', a role name, or 'host:<name>'. A host entry's name
    # must be a DNS-safe label (the sanitized form credentials carry — a raw
    # unsanitized name here would silently never match). A ROLE entry must not
    # contain ':' — that namespace is reserved for prefixed entry kinds, and a
    # colon in a role name is a typo'd host: entry waiting to grant nothing.
    from .hosts import valid_label
    for entry in src + dst:
        if entry == "*":
            continue
        if entry.startswith("host:"):
            name = entry[len("host:"):]
            if not valid_label(name):
                raise ValueError(
                    f"grant #{i}: bad host entry {entry!r} — the name must be "
                    f"a DNS-safe label (lowercase [a-z0-9-], as `gw watch` "
                    f"shows it)")
        elif ":" in entry:
            raise ValueError(
                f"grant #{i}: bad entry {entry!r} — a role name can't contain "
                f"':' (did you mean 'host:<name>'?)")
    for p in ports:
        if p == "*":
            continue
        proto, _, num = p.partition("/")
        if proto not in ("tcp", "udp") or not num.isdigit() \
                or not (1 <= int(num) <= 65535):
            raise ValueError(f"grant #{i}: bad port {p!r} "
                             f"(want 'tcp/5432', 'udp/51900', or '*')")
    out = {"from": sorted(src), "to": sorted(dst), "ports": sorted(ports)}
    if relay:
        # Omitted when false; `relay` is now a no-op but is kept in the signed
        # output when true so that old signed tables with `relay = true` still
        # verify.
        out["relay"] = True
    return out


@dataclass
class GrantTable:
    """
    The mesh's signed access policy: an allow-only list of grants,
    `from-roles → to-roles : ports`. CA-signed and distributed via the
    directory sync, so nodes adopt it like any other signed fact.

    This table DERIVES the tunnel topology (a peer link exists iff some grant
    connects two nodes' roles — see policy.peers_allowed), with one rule
    hardwired BENEATH it in code, deliberately not expressible here: every
    node always peers with the anchor (role/segment `*`). The channel that
    carries the policy must never be prunable by the policy.

    seq is monotonic: nodes adopt a table only if its seq exceeds the one they
    hold, so an old table can't be replayed to reopen a deleted grant.
    """
    seq: int
    grants: list          # normalized [{"from": [...], "to": [...], "ports": [...]}]
    ca_sig: bytes = field(default=b"", repr=False)

    def _body_dict(self) -> dict[str, Any]:
        return {"grants": self.grants, "seq": self.seq}

    def sign(self, ca_priv: Ed25519PrivateKey) -> "GrantTable":
        sig = ca_priv.sign(_canonical(self._body_dict()))
        return replace(self, ca_sig=sig)

    def verify(self, ca_pubs: list[bytes]) -> None:
        """Verify the CA signature against the trusted set (any match).
        Raises ValueError on failure."""
        body = _canonical(self._body_dict())
        for raw_pub in ca_pubs:
            pub = Ed25519PublicKey.from_public_bytes(raw_pub)
            try:
                pub.verify(self.ca_sig, body)
                return
            except InvalidSignature:
                continue
        raise ValueError("policy: no trusted CA signature found")

    def to_dict(self) -> dict[str, Any]:
        d = self._body_dict()
        d["ca_sig"] = _b64e(self.ca_sig)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "GrantTable":
        seq = d["seq"]
        if not isinstance(seq, int) or seq < 0:
            raise ValueError("policy seq must be a non-negative integer")
        raw_grants = d["grants"]
        if not isinstance(raw_grants, list):
            raise ValueError("policy grants must be a list")
        grants = [_validate_grant(g, i) for i, g in enumerate(raw_grants)]
        return cls(seq=seq, grants=grants, ca_sig=_b64d(d["ca_sig"]))
