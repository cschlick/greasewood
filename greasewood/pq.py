"""
greasewood.pq — post-quantum hardening via WireGuard preshared keys.

WireGuard's handshake is X25519, which a future quantum computer breaks —
and recorded traffic breaks retroactively (harvest-now-decrypt-later). The
protocol's designed-in mitigation is the optional 32-byte preshared key,
mixed symmetrically into the handshake KDF: as long as the PSK itself never
traveled over a quantum-readable channel, session keys stay sealed even
after X25519 falls.

greasewood's scheme (phase 1 — the group-secret design):

  * The mesh holds one or more 32-byte PQ SECRETS, named by integer EPOCH.
    They live in <data_dir>/pq_secrets.json (0600 root), installed by
    `gw pq rotate` (mint) / `gw pq install` (copy), and handed to new
    joiners over the door tunnel — whose own PSK is derived from the join
    token, so enrollment is already quantum-safe end to end. Between
    existing machines the share token moves over the operator's channel
    (modern OpenSSH does hybrid PQ key exchange by default).

  * Each pair's WireGuard PSK is DERIVED, never negotiated:
    HKDF(secret, sorted(wg_pub_a, wg_pub_b), epoch). Both ends compute the
    identical key independently, so there is no exchange to protect and no
    pairwise coordination — the same property the door derivation has.

  * Nodes advertise WHICH epochs they hold (an unsigned display-style
    NodeRecord field, like `version`); a pair turns its PSK on only when
    both records advertise a common epoch, and uses the HIGHEST common one.
    Rollout and rotation are therefore gradual: un-upgraded nodes keep
    classical links, and a new epoch takes over pairwise as it spreads.

Trust delta (documented in security.md): it is a GROUP secret — any mesh
member can derive any pair's PSK. Against the actual threat (an outside
recorder who later gains a quantum computer) that is a complete fix; a
quantum adversary who ALSO compromises a member gets cross-pair decryption,
where per-pair KEMs (phase 2) would not. The classical Noise layer still
separates pairs either way.

Phase 2 — per-pair ML-KEM-768 (the bottom half of this module):

  * Each node holds an ML-KEM-768 keypair (the 64-byte seed in
    <data_dir>/pq_kem.json, 0600 root, generated automatically) and
    advertises the public key in its NodeRecord. Feature-detected: a node
    whose cryptography build lacks ML-KEM simply doesn't advertise and
    stays on phase 1.

  * For each pair, the node with the LOWER id encapsulates to the peer's
    KEM key once and gossips the ciphertext in its record; the peer
    decapsulates. Both ends publish a short MARK (a truncated hash of the
    derived PSK) and the pair switches to the KEM PSK only when each sees
    the other's matching mark — the same both-ends-ready gate the epoch
    layer uses, so a half-converged pair keeps its previous key.

  * The KEM PSK mixes BOTH layers: HKDF over the ML-KEM shared secret
    concatenated with the highest common group-epoch secret (when one
    exists). An attacker must beat both. A member compromise now exposes
    only that member's own edges — the phase-1 cross-pair caveat is gone
    for KEM-enabled pairs.

  * All KEM record fields are unsigned display-style fields like
    pq_epochs: tampering them can only DELAY a pair's upgrade (the mark
    gate fails and the pair stays on the previous layer), never decrypt.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import struct
from pathlib import Path

from .keys import atomic_write

log = logging.getLogger(__name__)

SECRETS_BASENAME = "pq_secrets.json"
SHARE_PREFIX = "gwpq1."

_SALT = b"greasewood-pq-v1"
_INFO_PSK = b"gw/pq/psk/v1"

# Advertise at most this many epochs (newest win). Bounds the record field a
# hostile/buggy peer can inflate and keeps rotation hygiene honest: retire old
# epochs rather than hoarding them.
MAX_EPOCHS = 16


# ---------------------------------------------------------------------------
# Secret store — <data_dir>/pq_secrets.json: {"epochs": {"<n>": "<b64 32B>"}}
# ---------------------------------------------------------------------------

def secrets_path(data_dir: Path) -> Path:
    return Path(data_dir) / SECRETS_BASENAME


def load_secrets(data_dir: Path) -> "dict[int, bytes]":
    """The PQ secrets this node holds, epoch → 32 raw bytes. {} when the file
    is absent or unreadable (unreadable includes a non-root reader — the file
    is 0600 root like every other key). A malformed entry is skipped, not
    fatal: one bad epoch must not take down PSK management for the rest."""
    try:
        data = json.loads(secrets_path(data_dir).read_text())
    except (FileNotFoundError, PermissionError):
        return {}
    except (OSError, ValueError) as e:
        log.warning("pq secrets file unreadable (%s) — treating as none", e)
        return {}
    out: "dict[int, bytes]" = {}
    for k, v in (data.get("epochs") or {}).items():
        try:
            epoch, raw = int(k), base64.b64decode(v)
        except (TypeError, ValueError):
            log.warning("pq secrets: skipping malformed epoch %r", k)
            continue
        if epoch > 0 and len(raw) == 32:
            out[epoch] = raw
        else:
            log.warning("pq secrets: skipping invalid epoch %r", k)
    return out


def save_secret(data_dir: Path, epoch: int, secret: bytes) -> None:
    """Add one epoch's secret to the store (0600, atomic). Refuses to silently
    REPLACE an existing epoch with different bytes — two secrets under one
    epoch number would split the mesh into halves that derive different PSKs
    and can't tell why."""
    if epoch <= 0 or len(secret) != 32:
        raise ValueError("a pq secret is a positive epoch and 32 bytes")
    current = load_secrets(data_dir)
    if epoch in current and current[epoch] != secret:
        raise ValueError(
            f"epoch {epoch} already holds a DIFFERENT secret on this node — "
            f"someone minted epoch {epoch} twice. Mint a fresh epoch "
            f"(gw pq rotate) instead of overwriting.")
    current[epoch] = secret
    payload = {"epochs": {str(e): base64.b64encode(s).decode()
                          for e, s in sorted(current.items())}}
    atomic_write(secrets_path(data_dir), json.dumps(payload, indent=2) + "\n",
                 mode=0o600)


def generate_secret() -> bytes:
    return os.urandom(32)


def next_epoch(secrets: "dict[int, bytes]") -> int:
    return (max(secrets) + 1) if secrets else 1


# ---------------------------------------------------------------------------
# Share token — how a secret moves between machines: "gwpq1." +
# base64url_nopad(epoch[4 BE] + secret[32]). Same shape as the join token.
# ---------------------------------------------------------------------------

def encode_share(epoch: int, secret: bytes) -> str:
    if epoch <= 0 or epoch >= 2 ** 32 or len(secret) != 32:
        raise ValueError("a pq share is a positive 32-bit epoch and 32 bytes")
    payload = struct.pack(">I", epoch) + secret
    return SHARE_PREFIX + base64.urlsafe_b64encode(payload).rstrip(b"=").decode()


def decode_share(share: str) -> "tuple[int, bytes]":
    """(epoch, secret) from a share token. ValueError on anything malformed."""
    if not share.startswith(SHARE_PREFIX):
        raise ValueError(f"a pq share starts with {SHARE_PREFIX!r}")
    b64 = share[len(SHARE_PREFIX):]
    payload = base64.urlsafe_b64decode(b64 + "=" * ((-len(b64)) % 4))
    if len(payload) != 4 + 32:
        raise ValueError("pq share payload must be 36 bytes")
    epoch = struct.unpack(">I", payload[:4])[0]
    if epoch == 0:
        raise ValueError("pq share epoch must be positive")
    return epoch, payload[4:]


# ---------------------------------------------------------------------------
# Derivation — both ends compute the pair PSK independently.
# ---------------------------------------------------------------------------

def derive_psk_b64(secret: bytes, epoch: int,
                   wg_pub_a_b64: str, wg_pub_b_b64: str) -> str:
    """The pair's WireGuard PSK (base64, 32 bytes): HKDF-SHA256 of the epoch
    secret, bound to the epoch number and the SORTED pair of WG public keys —
    symmetric by construction, so both ends derive the same key with no
    message exchanged, and a re-keyed node gets fresh PSKs automatically."""
    # HKDF-Extract (RFC 5869 §2.2), same construction as door.derive_door_params.
    prk = hmac.new(_SALT, secret, hashlib.sha256).digest()
    a, b = sorted((base64.b64decode(wg_pub_a_b64), base64.b64decode(wg_pub_b_b64)))
    info = _INFO_PSK + struct.pack(">I", epoch) + a + b
    # HKDF-Expand (§2.3); one block suffices for 32 bytes.
    okm = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return base64.b64encode(okm).decode()


def common_epoch(mine: "dict[int, bytes] | set | list",
                 theirs: "list | set") -> "int | None":
    """The epoch a pair should use: the highest both ends hold/advertise, or
    None (→ no PSK, classical link)."""
    shared = set(mine) & set(theirs)
    return max(shared) if shared else None


def psk_fingerprint(psk_b64: str) -> str:
    """A short non-reversible fingerprint of a PSK, for drift comparison and
    display. The live dump's PSK value never leaves wg.get_peers as anything
    but this."""
    return hashlib.sha256(psk_b64.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Phase 2 — per-pair ML-KEM-768.
#
# State file <data_dir>/pq_kem.json (0600 root, atomic):
#   {"seed":  "<b64 64B ML-KEM seed>",
#    "pairs": {"<peer id hex>": {"pk": fp16, "ct": b64, "ss": b64}},   # encapsulator side
#    "adv":   {"pub": b64, "cts": {...}, "marks": {...}}}              # what the record carries
# "adv" is rebuilt by the reconcile loop every cycle and read verbatim by
# record builders (_republish_own_record), so the published view and the
# derivation inputs can never disagree.
# ---------------------------------------------------------------------------

KEM_STATE_BASENAME = "pq_kem.json"
KEM_PUB_LEN = 1184   # ML-KEM-768 encapsulation key
KEM_CT_LEN = 1088    # ML-KEM-768 ciphertext
KEM_SEED_LEN = 64
# Bounds the kem_cts/kem_marks a hostile record can inflate (mirrors MAX_EPOCHS).
MAX_KEM_PEERS = 128

_SALT_V2 = b"greasewood-pq-v2"
_INFO_PSK_V2 = b"gw/pq/psk/v2"
_MARK_TAG = b"gw/pq/mark/v1"
_KEMFP_TAG = b"gw/pq/kempk/v1"

_KEM_OK: "bool | None" = None


def kem_available() -> bool:
    """Whether this runtime's cryptography/OpenSSL can do ML-KEM-768 (needs
    cryptography >= 48 on a capable OpenSSL). Checked by exercising the API
    once, not by version-string guessing; cached."""
    global _KEM_OK
    if _KEM_OK is None:
        try:
            from cryptography.hazmat.primitives.asymmetric import mlkem
            mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(KEM_SEED_LEN))
            _KEM_OK = True
        except Exception:
            _KEM_OK = False
    return _KEM_OK


def kem_state_path(data_dir: Path) -> Path:
    return Path(data_dir) / KEM_STATE_BASENAME


def kem_fp(pub_b64: str) -> str:
    """Short fingerprint of a KEM public key — tags a ciphertext with WHICH
    key it was encapsulated to, so a rotated key invalidates old ciphertexts
    without anyone having to decapsulate garbage."""
    return hashlib.sha256(_KEMFP_TAG + pub_b64.encode()).hexdigest()[:16]


def derive_psk_v2_b64(ss: bytes, epoch_secret: "bytes | None", epoch: int,
                      wg_pub_a_b64: str, wg_pub_b_b64: str,
                      ct_b64: str) -> str:
    """The pair's KEM-layer WireGuard PSK: HKDF-SHA256 over the ML-KEM shared
    secret CONCATENATED with the group-epoch secret (when the pair has one),
    bound to the epoch number, the sorted WG public keys and the exact
    ciphertext. Mixing both layers means an attacker must beat both; binding
    the ciphertext means a re-encapsulation yields a visibly fresh key."""
    prk = hmac.new(_SALT_V2, ss + (epoch_secret or b""), hashlib.sha256).digest()
    a, b = sorted((base64.b64decode(wg_pub_a_b64), base64.b64decode(wg_pub_b_b64)))
    ct_h = hashlib.sha256(base64.b64decode(ct_b64)).digest()
    info = _INFO_PSK_V2 + struct.pack(">I", epoch) + a + b + ct_h
    okm = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return base64.b64encode(okm).decode()


def psk_mark(psk_b64: str) -> str:
    """The published readiness mark: a truncated domain-separated hash of the
    derived PSK. Matching marks on both records prove both ends computed the
    identical key, so the pair can switch without a negotiation; the mark
    itself reveals nothing useful (256-bit preimage behind 64 shown bits)."""
    return hashlib.sha256(_MARK_TAG + psk_b64.encode()).hexdigest()[:16]


def load_kem_adv(data_dir: Path) -> "tuple[str, dict, dict]":
    """(pub_b64, cts, marks) — the KEM fields this node's record should carry,
    as last staged by the reconcile loop. Empty on absence/unreadable (which
    includes non-root readers), so record builders degrade to a kem-less
    record rather than erroring."""
    try:
        data = json.loads(kem_state_path(data_dir).read_text())
    except (OSError, ValueError):
        return "", {}, {}
    adv = data.get("adv") or {}
    pub = adv.get("pub") or ""
    cts = adv.get("cts") or {}
    marks = adv.get("marks") or {}
    if not isinstance(pub, str) or not isinstance(cts, dict) \
            or not isinstance(marks, dict):
        return "", {}, {}
    return pub, cts, marks


class KemManager:
    """Per-cycle ML-KEM pair-state manager, loaded by the reconcile loop.

    One instance per reconcile pass: `pair_psk()` once per candidate peer
    (it stages the ciphertexts and marks the record should advertise), then
    `finish()` to garbage-collect departed peers and persist iff anything
    changed. Everything it computes is deterministic from the state file
    plus the peers' gossiped records — there is no negotiation."""

    def __init__(self, data_dir: Path, own_id_hex: str) -> None:
        self._path = kem_state_path(data_dir)
        self._own_hex = own_id_hex
        self._pairs: "dict[str, dict]" = {}
        self._priv = None
        self.pub_b64: "str | None" = None
        self._seed_b64 = ""
        self._dirty = False
        self._seen: "set[str]" = set()
        self._cts: "dict[str, dict]" = {}
        self._marks: "dict[str, str]" = {}
        self._old_adv: dict = {}
        if not kem_available():
            return
        from cryptography.hazmat.primitives.asymmetric import mlkem
        try:
            data = json.loads(self._path.read_text())
        except FileNotFoundError:
            data = None
        except (OSError, ValueError) as e:
            # A corrupt state file must NOT silently mint a fresh keypair —
            # that would churn every pair's PSK. Stay kem-less and say why.
            log.warning("pq kem state unreadable (%s) — KEM layer off until "
                        "%s is fixed or removed", e, self._path)
            return
        seed = None
        if data is not None:
            try:
                seed = base64.b64decode(data.get("seed") or "")
            except (TypeError, ValueError):
                seed = None
            if seed is not None and len(seed) != KEM_SEED_LEN:
                log.warning("pq kem seed malformed — KEM layer off until "
                            "%s is fixed or removed", self._path)
                return
            pairs = data.get("pairs")
            if isinstance(pairs, dict):
                self._pairs = {k: v for k, v in pairs.items()
                               if isinstance(v, dict)}
            self._old_adv = data.get("adv") or {}
        if seed is None:
            seed = os.urandom(KEM_SEED_LEN)
            self._dirty = True
        self._seed_b64 = base64.b64encode(seed).decode()
        self._priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
        self.pub_b64 = base64.b64encode(
            self._priv.public_key().public_bytes_raw()).decode()

    def pair_psk(self, peer_id_hex: str, peer_kem_pub_b64: str,
                 peer_cts: dict, peer_marks: dict,
                 epoch: "int | None", epoch_secret: "bytes | None",
                 own_wg_pub_b64: str, peer_wg_pub_b64: str) -> "str | None":
        """The KEM-layer PSK for this pair IF the two-way mark gate passes,
        else None (caller falls back to the epoch layer). Stages this pair's
        advertised ciphertext/mark as a side effect either way, so the gossip
        that lets the pair converge is always flowing."""
        self._seen.add(peer_id_hex)
        if self.pub_b64 is None or not peer_kem_pub_b64:
            return None
        if self._own_hex < peer_id_hex:
            # Encapsulator: one encapsulation per (peer, peer-key), persisted —
            # a stable ciphertext keeps the record (and the PSK) from churning.
            fp = kem_fp(peer_kem_pub_b64)
            st = self._pairs.get(peer_id_hex)
            if not st or st.get("pk") != fp:
                try:
                    from cryptography.hazmat.primitives.asymmetric import mlkem
                    pub = mlkem.MLKEM768PublicKey.from_public_bytes(
                        base64.b64decode(peer_kem_pub_b64))
                    ss, ct = pub.encapsulate()
                except Exception:
                    return None   # garbage advertised key — not our move
                st = {"pk": fp, "ct": base64.b64encode(ct).decode(),
                      "ss": base64.b64encode(ss).decode()}
                self._pairs[peer_id_hex] = st
                self._dirty = True
            try:
                ss = base64.b64decode(st["ss"])
                ct_b64 = st["ct"]
            except (KeyError, TypeError, ValueError):
                return None
        else:
            # Decapsulator: use the ciphertext the peer addressed to us —
            # only if it names our CURRENT key (a stale one would decapsulate
            # to garbage via ML-KEM's implicit rejection and never converge).
            entry = (peer_cts or {}).get(self._own_hex)
            if not isinstance(entry, dict) or entry.get("pk") != kem_fp(self.pub_b64):
                return None
            ct_b64 = entry.get("ct") or ""
            try:
                ss = self._priv.decapsulate(base64.b64decode(ct_b64))
            except Exception:
                return None
        psk = derive_psk_v2_b64(ss, epoch_secret, epoch or 0,
                                own_wg_pub_b64, peer_wg_pub_b64, ct_b64)
        mark = psk_mark(psk)
        self._marks[peer_id_hex] = mark
        if self._own_hex < peer_id_hex:
            self._cts[peer_id_hex] = {"pk": self._pairs[peer_id_hex]["pk"],
                                      "ct": ct_b64}
        # The gate: enable only when the peer's published mark for US matches,
        # i.e. the peer provably derived the identical key. Until then the
        # caller keeps the pair on its previous layer — no flag-day, no
        # half-keyed link beyond one gossip round.
        if (peer_marks or {}).get(self._own_hex) != mark:
            return None
        return psk

    def finish(self, keep: "set[str] | None" = None) -> None:
        """GC departed peers, persist iff changed. Call once after the pass.
        `keep` names peers whose pair state must survive even though no PSK
        decision ran for them this cycle (e.g. a record that transiently
        failed verification mid-renewal) — dropping those would churn the
        encapsulation, and with it the pair's PSK, for no reason."""
        if self.pub_b64 is None:
            return
        for gone in set(self._pairs) - self._seen - (keep or set()):
            del self._pairs[gone]
            self._dirty = True
        adv = {"pub": self.pub_b64,
               "cts": {k: self._cts[k] for k in sorted(self._cts)},
               "marks": {k: self._marks[k] for k in sorted(self._marks)}}
        if not self._dirty and adv == self._old_adv:
            return
        payload = {"seed": self._seed_b64,
                   "pairs": {k: self._pairs[k] for k in sorted(self._pairs)},
                   "adv": adv}
        atomic_write(self._path, json.dumps(payload, indent=2) + "\n",
                     mode=0o600)
        self._old_adv = adv
        self._dirty = False
