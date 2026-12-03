"""
greasewood.pq — the post-quantum PSK layer.

What must hold:
  * Derivation is symmetric and bound: both ends compute the identical PSK
    with no exchange; a different pair, epoch, or secret gives a different key.
  * The secret store is 0600, additive, and refuses to overwrite an epoch
    with different bytes (two secrets under one number would split the mesh).
  * Share tokens round-trip and reject garbage.
  * pq_epochs rides the NodeRecord UNSIGNED (like version): flipping it does
    not break the self-signature, absent means [], hostile values are dropped.
  * The reconcile loop installs the PSK when both ends advertise a common
    epoch, rotates it when a higher common epoch appears, clears it when the
    peer stops advertising — and with pq_secrets=None never touches PSKs.
  * The drift detector republishes the record when the held set changes.
"""
import base64
import datetime as dt
import json
import os
import stat

import pytest

from greasewood import pq, reconcile
from greasewood.directory import Directory
from greasewood.keys import CAKeys, NodeKeys
from greasewood.reconcile import reconcile_once
from greasewood.wire import Credential, NodeRecord

_UTC = dt.timezone.utc


def _cred(node, ca, hostname):
    now = dt.datetime.now(_UTC).replace(microsecond=0)
    return Credential(
        id_pub=node.id_pub_bytes, wg_pub=node.wg_pub_bytes, addr=node.addr,
        hostname=hostname, caps=["segment:mesh"], iat=now,
        exp=now + dt.timedelta(seconds=3600),
    ).sign(ca.ca_priv)


def _record(node, cred, pq_epochs=(), seq=1):
    return NodeRecord(
        id_pub=node.id_pub_bytes, seq=seq, endpoints=["[2001:db8::1]:51900"],
        cred=cred, pq_epochs=list(pq_epochs),
    ).sign(node.id_priv)


# ---------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------

def test_derivation_is_symmetric_and_bound():
    s = os.urandom(32)
    a = base64.b64encode(os.urandom(32)).decode()
    b = base64.b64encode(os.urandom(32)).decode()
    c = base64.b64encode(os.urandom(32)).decode()
    psk = pq.derive_psk_b64(s, 1, a, b)
    # Symmetric: both ends derive the identical key — the whole design.
    assert pq.derive_psk_b64(s, 1, b, a) == psk
    # A WireGuard PSK: 32 bytes of base64.
    assert len(base64.b64decode(psk)) == 32
    # Bound to pair, epoch, and secret — change any one, the key changes.
    assert pq.derive_psk_b64(s, 1, a, c) != psk
    assert pq.derive_psk_b64(s, 2, a, b) != psk
    assert pq.derive_psk_b64(os.urandom(32), 1, a, b) != psk


def test_common_epoch_is_highest_shared():
    assert pq.common_epoch({1: b"", 2: b""}, [2, 3]) == 2
    assert pq.common_epoch({1: b"", 3: b""}, [1, 3]) == 3
    assert pq.common_epoch({1: b""}, []) is None
    assert pq.common_epoch({}, [1]) is None


# ---------------------------------------------------------------------------
# Secret store + share tokens
# ---------------------------------------------------------------------------

def test_store_roundtrip_mode_and_no_silent_overwrite(tmp_path):
    s1, s2 = os.urandom(32), os.urandom(32)
    pq.save_secret(tmp_path, 1, s1)
    pq.save_secret(tmp_path, 2, s2)
    assert pq.load_secrets(tmp_path) == {1: s1, 2: s2}
    mode = stat.S_IMODE(os.stat(pq.secrets_path(tmp_path)).st_mode)
    assert mode == 0o600
    # Same epoch + same bytes: idempotent. Different bytes: refused — two
    # secrets under one epoch number would partition the mesh invisibly.
    pq.save_secret(tmp_path, 1, s1)
    with pytest.raises(ValueError, match="DIFFERENT secret"):
        pq.save_secret(tmp_path, 1, os.urandom(32))
    assert pq.next_epoch(pq.load_secrets(tmp_path)) == 3
    assert pq.next_epoch({}) == 1


def test_store_tolerates_absence_and_garbage(tmp_path):
    assert pq.load_secrets(tmp_path) == {}
    pq.secrets_path(tmp_path).write_text("not json")
    assert pq.load_secrets(tmp_path) == {}
    # One malformed entry is skipped, the rest still load.
    good = os.urandom(32)
    pq.secrets_path(tmp_path).write_text(json.dumps({"epochs": {
        "2": base64.b64encode(good).decode(),
        "x": "zzz", "0": base64.b64encode(good).decode(), "3": "c2hvcnQ=",
    }}))
    assert pq.load_secrets(tmp_path) == {2: good}


def test_share_token_roundtrip_and_rejection():
    s = os.urandom(32)
    share = pq.encode_share(7, s)
    assert share.startswith("gwpq1.")
    assert pq.decode_share(share) == (7, s)
    for bad in ("nope", "gwpq1.", "gwpq1.AAAA", pq.encode_share(7, s)[:-4]):
        with pytest.raises(ValueError):
            pq.decode_share(bad)
    with pytest.raises(ValueError):
        pq.encode_share(0, s)


# ---------------------------------------------------------------------------
# Wire: pq_epochs is unsigned and sanitized
# ---------------------------------------------------------------------------

def test_pq_epochs_rides_the_record_unsigned():
    ca, node = CAKeys.generate(), NodeKeys.generate()
    rec = _record(node, _cred(node, ca, "n1"), pq_epochs=[2, 1])
    d = rec.to_dict()
    assert d["pq_epochs"] == [1, 2]
    back = NodeRecord.from_dict(d)
    back.verify_structural()
    assert back.pq_epochs == [1, 2]
    # Unsigned: stripping the field must NOT break the self-signature — that
    # is what keeps a 0.9.x fleet interoperable with records carrying it.
    d.pop("pq_epochs")
    stripped = NodeRecord.from_dict(d)
    stripped.verify_structural()
    assert stripped.pq_epochs == []
    # Omitted from the wire when empty (an old-style record is byte-identical).
    assert "pq_epochs" not in _record(node, _cred(node, ca, "n1")).to_dict()


def test_pq_epochs_hostile_values_are_dropped():
    ca, node = CAKeys.generate(), NodeKeys.generate()
    d = _record(node, _cred(node, ca, "n1"), pq_epochs=[1]).to_dict()
    d["pq_epochs"] = [0, -3, True, 2, 2, 2 ** 40, 5]
    assert NodeRecord.from_dict(d).pq_epochs == [2, 5]
    d["pq_epochs"] = list(range(1, 100))        # inflation → newest MAX_EPOCHS
    assert len(NodeRecord.from_dict(d).pq_epochs) == pq.MAX_EPOCHS
    d["pq_epochs"] = ["1", 2]                   # non-ints dropped, not fatal
    assert NodeRecord.from_dict(d).pq_epochs == [2]


# ---------------------------------------------------------------------------
# Reconcile: install / rotate / clear / off
# ---------------------------------------------------------------------------

class _FakeWg:
    """wg stand-in that tracks per-peer PSK fingerprints like the real dump."""
    def __init__(self):
        self.peers = {}
        self.psk_calls = []           # (pub, psk_b64 or None)

    def get_peers(self, iface):
        return dict(self.peers)

    def set_peer(self, iface, wg_pub_b64, allowed_ips, endpoint=None, keepalive=25):
        from greasewood.wg import LivePeer
        ips = [allowed_ips] if isinstance(allowed_ips, str) else list(allowed_ips)
        prior = self.peers.get(wg_pub_b64)
        self.peers[wg_pub_b64] = LivePeer(
            wg_pub_b64=wg_pub_b64, endpoint=endpoint or "",
            allowed_ips=",".join(f"{ip}/128" for ip in ips), keepalive=keepalive,
            psk_fp=prior.psk_fp if prior else "",   # wg set never touches a PSK
        )

    def set_peer_psk(self, iface, wg_pub_b64, psk_b64):
        self.psk_calls.append((wg_pub_b64, psk_b64))
        self.peers[wg_pub_b64].psk_fp = (
            pq.psk_fingerprint(psk_b64) if psk_b64 else "")

    def remove_peer(self, iface, wg_pub_b64, allowed_ips=None):
        self.peers.pop(wg_pub_b64, None)


def _mesh(local_epochs, peer_epochs):
    ca, local, peer = CAKeys.generate(), NodeKeys.generate(), NodeKeys.generate()
    directory = Directory()
    directory.put(_record(local, _cred(local, ca, "local"),
                          pq_epochs=sorted(local_epochs)))
    peer_cred = _cred(peer, ca, "peer")
    directory.put(_record(peer, peer_cred, pq_epochs=sorted(peer_epochs)))
    secrets = {e: bytes([e]) * 32 for e in local_epochs}
    peer_pub = base64.b64encode(peer.wg_pub_bytes).decode()
    local_pub = base64.b64encode(local.wg_pub_bytes).decode()
    return ca, local, directory, secrets, local_pub, peer_pub, peer, peer_cred


def _run(ca, local, directory, secrets):
    return reconcile_once("gw0", directory, local.id_pub_bytes,
                          ["segment:mesh"], [ca.ca_pub_bytes], set(),
                          pq_secrets=secrets)


def test_reconcile_installs_the_derived_psk(monkeypatch):
    ca, local, directory, secrets, local_pub, peer_pub, _pk, _pc = \
        _mesh({1, 2}, {1, 2, 3})
    fake = _FakeWg()
    monkeypatch.setattr(reconcile, "wgmod", fake)
    _run(ca, local, directory, secrets)
    # Highest common epoch is 2; the installed PSK is exactly the derivation.
    want = pq.derive_psk_b64(secrets[2], 2, local_pub, peer_pub)
    assert fake.psk_calls == [(peer_pub, want)]
    # Idempotent: a second pass sees the matching fingerprint and stays quiet.
    _run(ca, local, directory, secrets)
    assert len(fake.psk_calls) == 1


def test_reconcile_rotates_and_clears(monkeypatch):
    ca, local, directory, secrets, local_pub, peer_pub, peer, peer_cred = \
        _mesh({1, 2}, {1})
    fake = _FakeWg()
    monkeypatch.setattr(reconcile, "wgmod", fake)
    _run(ca, local, directory, secrets)
    # Common epoch is 1 (we hold 2, the peer doesn't advertise it yet).
    assert fake.psk_calls[-1] == (
        peer_pub, pq.derive_psk_b64(secrets[1], 1, local_pub, peer_pub))
    # The peer's daemon picks up epoch 2 and republishes → the pair re-keys
    # onto the higher epoch on our next pass.
    directory.put(_record(peer, peer_cred, pq_epochs=[1, 2], seq=2))
    _run(ca, local, directory, secrets)
    assert fake.psk_calls[-1] == (
        peer_pub, pq.derive_psk_b64(secrets[2], 2, local_pub, peer_pub))
    # Local operator deletes every secret → desired PSK None → cleared, and
    # the link converges back to classical WireGuard.
    _run(ca, local, directory, {})
    assert fake.psk_calls[-1] == (peer_pub, None)
    assert fake.peers[peer_pub].psk_fp == ""
    assert len(fake.psk_calls) == 3


def test_reconcile_with_no_common_epoch_or_management_off(monkeypatch):
    # Peer advertises nothing → no PSK call at all for that peer.
    ca, local, directory, secrets, _lp, peer_pub, _pk, _pc = _mesh({1, 2}, set())
    fake = _FakeWg()
    monkeypatch.setattr(reconcile, "wgmod", fake)
    _run(ca, local, directory, secrets)
    assert fake.psk_calls == []
    # pq_secrets=None → management off: even a stale installed PSK is left
    # alone (embedders/tests that never pass the argument see zero behavior
    # change, and a misread of "no secrets" can't strip a fleet's PSKs).
    fake.peers[peer_pub].psk_fp = "deadbeef"
    reconcile_once("gw0", directory, local.id_pub_bytes, ["segment:mesh"],
                   [ca.ca_pub_bytes], set())
    assert fake.psk_calls == []
    assert fake.peers[peer_pub].psk_fp == "deadbeef"


def test_drift_detector_republishes_on_epoch_change(tmp_path):
    """The ReconcileLoop republishes the record when held epochs drift from
    what the record advertises — same seam as the version/auto drift test."""
    ca, node = CAKeys.generate(), NodeKeys.generate()
    directory = Directory()
    directory.put(_record(node, _cred(node, ca, "n1"), pq_epochs=[1]))
    calls = []
    loop = reconcile.ReconcileLoop(
        "gw0", directory, node.id_pub_bytes, ["segment:mesh"],
        lambda: [ca.ca_pub_bytes], lambda: set(),
        data_dir=tmp_path, republish_version=lambda v: calls.append(v),
    )
    # (no daemon-version stamp in tmp_path → the version leg stays quiet)
    # Record says [1], we now hold {1, 2} → drift → republish.
    loop._reconcile_version({1: b"x" * 32, 2: b"y" * 32})
    assert len(calls) == 1
    # Record updated to match (simulating the republish) → quiet.
    directory.put(_record(node, _cred(node, ca, "n1"), pq_epochs=[1, 2], seq=2))
    loop._reconcile_version({1: b"x" * 32, 2: b"y" * 32})
    assert len(calls) == 1
    # pq_secrets=None (no data_dir case) → pq never forces a republish.
    loop._reconcile_version(None)
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# gw watch: pq_epochs in the JSON model, common-epoch number in the roster
# ---------------------------------------------------------------------------

def test_watch_shows_pq_column(tmp_path):
    """The roster's `pq` column shows the epoch a pair's PSK runs on — the
    highest epoch both this node and the peer advertise — and the JSON model
    carries each node's advertised epochs. A node advertising nothing shows an
    empty cell: that link is classical."""
    import contextlib
    import io
    import types

    from greasewood import status
    from greasewood.config import load_config
    from greasewood.keys import derive_addr

    ca = CAKeys.generate()
    me = NodeKeys.load_or_generate(tmp_path)
    (tmp_path / "gw.toml").write_text(f"""[node]
hostname = "web1"
data_dir = "{tmp_path}"
role = "node"
[network]
interface = "gw-mesh"
mesh_domain = "gw.internal"
seeds = []
[ca]
trusted_pubs = ["{ca.ca_pub_hex}"]
""")
    cfg = load_config(tmp_path / "gw.toml")

    def cred(node, hostname):
        now = dt.datetime.now(_UTC).replace(microsecond=0)
        return Credential(
            id_pub=node.id_pub_bytes, wg_pub=node.wg_pub_bytes,
            addr=derive_addr(node.id_pub_bytes), hostname=hostname,
            caps=["role:node"], iat=now, exp=now + dt.timedelta(hours=24),
        ).sign(ca.ca_priv)

    directory = Directory()
    directory.put(NodeRecord(id_pub=me.id_pub_bytes, seq=1, endpoints=[],
                             cred=cred(me, "web1"),
                             pq_epochs=[1, 2]).sign(me.id_priv))
    nas = NodeKeys.generate()
    directory.put(NodeRecord(id_pub=nas.id_pub_bytes, seq=1, endpoints=[],
                             cred=cred(nas, "nas"),
                             pq_epochs=[2, 3]).sign(nas.id_priv))
    mac = NodeKeys.generate()
    directory.put(NodeRecord(id_pub=mac.id_pub_bytes, seq=1, endpoints=[],
                             cred=cred(mac, "mac1")).sign(mac.id_priv))
    directory.save(cfg.dir_cache_path)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert status.cmd_watch(types.SimpleNamespace(
            config=str(tmp_path / "gw.toml"), json=True, snapshot=True)) == 0
    by = {n["hostname"]: n for n in json.loads(buf.getvalue())["nodes"]}
    assert by["web1"]["pq_epochs"] == [1, 2]
    assert by["nas"]["pq_epochs"] == [2, 3]
    assert by["mac1"]["pq_epochs"] == []

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert status.cmd_watch(types.SimpleNamespace(
            config=str(tmp_path / "gw.toml"))) == 0
    lines = buf.getvalue().splitlines()
    header = next(l for l in lines if " pq" in l and "ver" in l)
    roster = [l for l in lines if "│" in l]       # table rows only
    nas_line = next(l for l in roster if "nas" in l)
    mac_line = next(l for l in roster if "mac1" in l)
    web_line = next(l for l in roster if "web1" in l)
    col = header.index(" pq") + 1
    assert nas_line[col:col + 2].strip() == "2"    # highest common epoch
    assert web_line[col:col + 2].strip() == "2"    # self: newest held
    assert mac_line[col:col + 2].strip() == ""     # classical link


# ---------------------------------------------------------------------------
# Enrollment handoff: secrets ride the door reply; the joiner stores them
# ---------------------------------------------------------------------------

def test_enroll_reply_carries_pq_shares(tmp_path):
    """The anchor's success reply includes a share per held epoch (the door
    tunnel is PSK-protected by the out-of-band token, so this handoff is
    quantum-safe); an anchor holding nothing adds no key at all."""
    import socket
    import struct
    import types

    from greasewood.door import recv_msg
    from greasewood.enroll import EnrollContext, EnrollServer

    s1, s2 = os.urandom(32), os.urandom(32)
    pq.save_secret(tmp_path, 1, s1)
    pq.save_secret(tmp_path, 2, s2)

    ctx = EnrollContext(
        ca=object(), directory=types.SimpleNamespace(get=lambda *a: None),
        node_keys=NodeKeys.generate(), wg_iface="gw-mesh", data_dir=tmp_path)
    srv = EnrollServer(ctx, lambda *_: None)
    fake_cred = types.SimpleNamespace(to_dict=lambda: {"fake": True})
    ours, theirs = socket.socketpair()
    try:
        srv._send_credential(theirs, fake_cred)
        reply = recv_msg(ours)
    finally:
        ours.close()
        theirs.close()
    assert [pq.decode_share(s) for s in reply["pq_shares"]] == [(1, s1), (2, s2)]

    # No secrets → no key in the reply (an old joiner sees exactly today's shape).
    ctx2 = EnrollContext(
        ca=object(), directory=types.SimpleNamespace(get=lambda *a: None),
        node_keys=NodeKeys.generate(), wg_iface="gw-mesh",
        data_dir=tmp_path / "empty")
    srv2 = EnrollServer(ctx2, lambda *_: None)
    ours, theirs = socket.socketpair()
    try:
        srv2._send_credential(theirs, fake_cred)
        reply2 = recv_msg(ours)
    finally:
        ours.close()
        theirs.close()
    assert "pq_shares" not in reply2


# ---------------------------------------------------------------------------
# gw pq CLI: rotate mints + prints an installable share; install stores it
# ---------------------------------------------------------------------------

def test_cmd_pq_rotate_install_show(tmp_path, monkeypatch, capsys):
    import types

    from greasewood.cli import membership as m

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ca = CAKeys.generate()
    me = NodeKeys.load_or_generate(tmp_path)
    (tmp_path / "gw.toml").write_text(f"""[node]
hostname = "web1"
data_dir = "{tmp_path}"
role = "node"
[network]
interface = "gw-mesh"
mesh_domain = "gw.internal"
seeds = []
[ca]
trusted_pubs = ["{ca.ca_pub_hex}"]
""")
    args = types.SimpleNamespace(config=str(tmp_path / "gw.toml"),
                                 action="rotate", share=None)
    assert m.cmd_pq(args) == 0
    out = capsys.readouterr().out
    assert "initialized pq epoch 1" in out
    share = next(w for w in out.split() if w.startswith("gwpq1."))
    held = pq.load_secrets(tmp_path)
    assert pq.decode_share(share) == (1, held[1])

    # A second rotate mints epoch 2 and keeps epoch 1.
    assert m.cmd_pq(args) == 0
    assert sorted(pq.load_secrets(tmp_path)) == [1, 2]

    # install on a "different machine" stores the shared epoch.
    other = tmp_path / "other"
    other.mkdir()
    (other / "gw.toml").write_text((tmp_path / "gw.toml").read_text().replace(
        str(tmp_path), str(other)))
    args2 = types.SimpleNamespace(config=str(other / "gw.toml"),
                                  action="install", share=share)
    assert m.cmd_pq(args2) == 0
    assert pq.load_secrets(other) == {1: held[1]}

    # show renders held epochs without blowing up on an empty directory cache.
    args3 = types.SimpleNamespace(config=str(other / "gw.toml"),
                                  action="show", share=None)
    assert m.cmd_pq(args3) == 0
    assert "held epochs : 1" in capsys.readouterr().out
