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
