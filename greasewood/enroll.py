"""
greasewood.enroll — TCP enroll server and door-window watcher for the anchor.

EnrollServer
  Binds to [ANCHOR_DOOR_IP]:ENROLL_PORT (only reachable through the door WG tunnel).
  Accepts exactly one connection per door window.  On success: issues a credential,
  adds the new node as a peer on the main WG interface, sends the response, then
  calls on_done() which tears down the door and deletes the window file.

DoorWatcher
  Background thread in gw-run (anchor role only).  Polls data_dir/door_window.json
  every poll_interval seconds.  When a valid, unexpired window appears, it
  starts an EnrollServer.
  When the window is consumed, expired, or absent, it cleans up.

Wire framing: 4-byte big-endian length prefix + JSON body (max 64 KiB).
"""
from __future__ import annotations

import datetime as dt
import errno
from dataclasses import dataclass
import json
import logging
import socket
import struct
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from . import door
from .door import ENROLL_PORT, ANCHOR_DOOR_IP, DOOR_IFACE

from .loop import Loop

if TYPE_CHECKING:
    from .ca import CA
    from .directory import Directory
    from .keys import NodeKeys

log = logging.getLogger(__name__)
_UTC = dt.timezone.utc
# Wire framing lives in door.py (one definition for server + `gw join` client).
from .door import recv_msg as _recv_msg, send_msg as _send_msg


# ---------------------------------------------------------------------------
# EnrollContext — the mesh-scoped enrollment state (same for every window). The
# DoorWatcher holds one and passes it through to each EnrollServer verbatim, so
# a new field is added here and read where needed — not threaded through two
# constructors and a forwarding call. The per-WINDOW knobs (timeout, caps,
# pinned hostname, standing) stay explicit EnrollServer args: the split is the
# standing-door design in the type system (mesh-scoped vs window-scoped).
# ---------------------------------------------------------------------------

@dataclass
class EnrollContext:
    ca: "CA"
    directory: "Directory"
    node_keys: "NodeKeys"
    wg_iface: str
    get_ca_pubs: "Callable[[], list[bytes]]" = None
    get_revoked: "Callable[[], set[str]]" = None
    cache_path: "Path | None" = None
    control_port: int = 51902
    mesh_domain: "str | None" = None
    data_dir: "Path | None" = None


# ---------------------------------------------------------------------------
# EnrollServer
# ---------------------------------------------------------------------------

class EnrollServer:
    """
    TCP server bound to [ANCHOR_DOOR_IP]:ENROLL_PORT for one door window.

    Closes the window (calls on_done) on the FIRST successful enrollment, OR
    after `max_attempts` failed attempts, OR when the window times out —
    whichever comes first. Allowing a few failed attempts means a recoverable
    mistake (e.g. a hostname already taken) doesn't burn the whole invite: the
    joiner is told how many attempts remain and can retry on the same token.
    """

    def __init__(
        self,
        ctx: "EnrollContext",
        on_done: "Callable[..., None]",   # called with the close reason:
                                          # "enrolled" | "expired" |
                                          # "attempts_exhausted" | "superseded"
        *,
        timeout_secs: float = 900.0,
        max_attempts: int = 3,
        caps: "list[str] | None" = None,
        allowed_roles: "list[str] | None" = None,
        pinned_hostname: "str | None" = None,
        standing: bool = False,
        failover_blob: "str | None" = None,
    ) -> None:
        # Mesh-scoped state (see EnrollContext). mesh_domain is advertised to
        # joiners so every member mounts the mesh under the SAME suffix; data_dir
        # is where door status/history is persisted for `gw watch` (best-effort,
        # observability only — None disables it).
        self._ca = ctx.ca
        self._directory = ctx.directory
        self._node_keys = ctx.node_keys
        self._wg_iface = ctx.wg_iface
        self._get_ca_pubs = ctx.get_ca_pubs or (lambda: [])
        self._get_revoked = ctx.get_revoked or set
        self._cache_path = ctx.cache_path
        self._control_port = ctx.control_port
        self._mesh_domain = ctx.mesh_domain
        self._data_dir = ctx.data_dir
        # A STANDING door serves any number of enrollments and never closes on
        # its own — no deadline, no attempts-exhausted, success loops back to
        # accept. It ends only via stop() (daemon shutdown, `gw close-door`, or
        # a superseding invite clearing the window).
        self._standing = standing
        self._failover_blob = failover_blob
        self._on_done = on_done
        self._timeout = timeout_secs
        self._max_attempts = max_attempts
        # Caps the anchor authorized for this window (from `gw invite`) — the
        # BASE grant. The joiner does NOT choose these — the window is authoritative.
        self._caps = list(caps) if caps else ["role:node"]
        # The role MENU (from `gw invite --self-roles`): roles the joiner MAY
        # self-select from, added on top of the base. [] = classic invite where
        # any role in the request is ignored. The window is authoritative; the
        # joiner can only ever land within this set (subset-checked at enroll).
        self._allowed_roles = list(allowed_roles) if allowed_roles else []
        # If set (`gw invite --hostname`), the anchor pins the name: the joiner's
        # requested hostname is ignored and it can't rename later.
        self._pinned_hostname = pinned_hostname
        self._srv: socket.socket | None = None
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="enroll", daemon=True)

    def _status(self, fn, *args) -> None:
        """Best-effort door-status update — observability must never break the
        enrollment path, so swallow everything."""
        if self._data_dir is None:
            return
        try:
            fn(self._data_dir, *args)
        except Exception as e:  # noqa: BLE001
            log.debug("door status update failed: %s", e)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        # Signal the accept loop (which polls with a short timeout, so this is
        # honored within ~1 poll) AND close the socket. Closing alone does not
        # reliably wake a blocked accept() on Linux, so the flag is what makes
        # stop responsive — e.g. when the DoorWatcher clears a consumed window.
        self._stopped.set()
        if self._srv:
            try:
                self._srv.close()
            except Exception:
                pass

    def _serve(self) -> None:
        close_reason = "superseded"   # if we bail before the accept loop
        try:
            srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((ANCHOR_DOOR_IP, ENROLL_PORT))
            srv.listen(1)
            self._srv = srv
            if self._standing:
                log.info("enroll server ready on [%s]:%d (STANDING door — serves "
                         "any number of enrollments until closed)",
                         ANCHOR_DOOR_IP, ENROLL_PORT)
            else:
                log.info("enroll server ready on [%s]:%d (window %.0fs, up to %d attempt(s))",
                         ANCHOR_DOOR_IP, ENROLL_PORT, self._timeout, self._max_attempts)

            # One shared deadline across all attempts; each accept() waits only
            # for the time still left in the window. A standing door has neither
            # deadline nor a cumulative attempt budget.
            deadline = None if self._standing else time.monotonic() + self._timeout
            attempts_left = self._max_attempts
            success = False
            while attempts_left > 0 and not success and not self._stopped.is_set():
                if deadline is None:
                    remaining = 2.0
                else:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        log.info("enroll window expired")
                        close_reason = "expired"
                        break
                # Poll accept() with a SHORT timeout instead of blocking for the
                # whole window, so stop() / window-consumed is honored promptly
                # (a blocked accept() can't be reliably interrupted by close()).
                srv.settimeout(min(2.0, remaining))
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue  # re-check stop flag + deadline, then keep waiting
                except OSError:
                    break  # socket closed by stop()
                peer_ip = addr[0]
                log.info("enroll connection from %s", peer_ip)
                with conn:
                    conn.settimeout(30)
                    try:
                        success = self._handle(conn, peer_ip, attempts_left)
                    except Exception as e:
                        log.error("enroll error: %s", e)
                        self._status(door.mark_door_attempt, peer_ip, f"internal: {e}")
                        try:
                            _send_msg(conn, {"v": 1, "ok": False, "error": "internal",
                                             "reason": str(e),
                                             "attempts_remaining": attempts_left - 1})
                        except Exception:
                            pass
                        success = False
                if self._standing:
                    # Success or failure, the standing door stays open: loop
                    # back to accept. Failures don't accumulate toward a close
                    # (each joiner gets the per-connection budget).
                    if success:
                        log.info("standing door: enrollment complete, staying open")
                    success = False
                    continue
                if success:
                    close_reason = "enrolled"
                else:
                    attempts_left -= 1
                    if attempts_left > 0:
                        log.info("enrollment attempt failed; %d attempt(s) left", attempts_left)
                    else:
                        log.info("enrollment attempts exhausted; closing the door")
                        close_reason = "attempts_exhausted"

        except OSError as e:
            # stop() closes our listening socket out from under accept();
            # match the errno, not the message text.
            if e.errno == errno.EBADF or "closed" in str(e).lower():
                pass  # stopped via stop()
            else:
                log.error("enroll server OSError: %s", e)
        finally:
            self._status(door.mark_door_closed, close_reason)
            if self._srv:
                try:
                    self._srv.close()
                except Exception:
                    pass
            self._on_done(close_reason)

    def _handle(self, conn: socket.socket, peer_ip: str, attempts_left: int) -> bool:
        """One enrollment attempt, as a narrative: validate the request →
        issue + install (with rollback; a refusal is replied cleanly) → send
        the credential → best-effort second leg (the joiner's first record).
        Returns True if enrollment succeeded (the window should close), False
        on a refusal (the joiner may retry while attempts remain)."""
        id_pub_bytes, wg_pub_bytes, hostname, requested_roles = \
            self._validate_request(_recv_msg(conn))

        cred = self._issue_and_install(conn, peer_ip, attempts_left,
                                       id_pub_bytes, wg_pub_bytes, hostname,
                                       requested_roles)
        if cred is None:
            return False        # refused — a clean reply was already sent

        self._send_credential(conn, cred)
        self._receive_first_record(conn)
        # The credential was issued and the peer installed, so the enrollment
        # itself succeeded — the second-leg record publish is best-effort.
        return True

    def _validate_request(self, req: dict) -> "tuple[bytes, bytes, str, list]":
        """Decode + validate the enroll request. Raises ValueError on a
        malformed one (the accept loop counts it as a failed attempt)."""
        import base64

        if not isinstance(req, dict):
            raise ValueError("enroll request must be a JSON object")
        if req.get("v") != 1:
            raise ValueError(f"unsupported version: {req.get('v')}")
        if "id_pub" not in req or "wg_pub" not in req:
            raise ValueError("enroll request missing id_pub/wg_pub")
        id_pub_bytes = bytes.fromhex(req["id_pub"])
        wg_pub_bytes = base64.b64decode(req["wg_pub"])
        if len(id_pub_bytes) != 32:
            raise ValueError("id_pub must be 32 bytes")
        if len(wg_pub_bytes) != 32:
            raise ValueError("wg_pub must be 32 bytes")
        # Bound + shape the joiner hostname BEFORE it flows into the PoP body and
        # ca.issue: reject a non-string or an over-long / control-char name so it
        # can't bloat the registry/directory or inject into a display sink. (L5)
        raw_host = req.get("hostname")
        if raw_host is not None:
            if (not isinstance(raw_host, str) or len(raw_host) > 253
                    or any(ord(c) < 32 for c in raw_host)):
                raise ValueError("hostname must be a printable string of <= 253 chars")
        # Proof-of-possession of id_priv. The door seed authorizes that SOMEONE
        # may enroll; this proves they hold the private key for the id_pub they
        # present, so a token holder can't enroll under another node's public
        # id_pub (re-binding its caps/route). Fail CLOSED on any decode/verify
        # error. Brand-new and re-joining ids alike hold their id_priv and sign.
        from .wire import enroll_pop_body
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        sig = req.get("id_sig")
        if not isinstance(sig, str) or not sig:
            raise ValueError("enroll request missing id_sig (proof-of-possession)")
        try:
            Ed25519PublicKey.from_public_bytes(id_pub_bytes).verify(
                base64.b64decode(sig),
                enroll_pop_body(id_pub_bytes, wg_pub_bytes, req.get("hostname") or ""))
        except Exception:                             # fail closed on ANY error
            raise ValueError("invalid id_sig: joiner did not prove possession of "
                             "id_priv for the id_pub it presented")
        # Roles the joiner PROPOSES (`gw join --roles`). Only meaningful for a
        # menu invite; authorized against the window's menu at issue time, never
        # trusted as-is. Malformed → treated as none.
        raw_roles = req.get("roles") or []
        requested_roles = [str(r) for r in raw_roles] if isinstance(raw_roles, list) else []
        # Hostname: if the anchor pinned one at invite, it wins and the joiner's
        # requested name is ignored; otherwise the joiner names itself.
        hostname = self._pinned_hostname or str(req["hostname"])
        return id_pub_bytes, wg_pub_bytes, hostname, requested_roles

    def _issue_and_install(self, conn, peer_ip: str, attempts_left: int,
                           id_pub_bytes: bytes, wg_pub_bytes: bytes,
                           hostname: str, requested_roles: "list | None" = None):
        """Issue the CA credential and install the WireGuard peer — the two
        steps that can refuse. On either refusal, reply cleanly (never a raw
        traceback), roll back what this attempt created, and return None.
        Returns the Credential on success."""
        from . import wg as wgmod
        from .keys import derive_addr
        import base64

        # Caps = the window's BASE grant (anchor-decided at `gw invite`), PLUS,
        # only for a menu invite, the roles the joiner self-selected FROM the
        # window's menu. Without a menu the request's roles are ignored (the
        # window is authoritative). The joiner can never land outside the menu:
        # a request for a role the invite doesn't offer is REFUSED (not silently
        # dropped), and the anchor still CA-signs the result, so this is a bounded
        # self-selection, not self-assertion.
        caps = list(self._caps)
        if self._allowed_roles:
            picked = [r for r in (requested_roles or []) if r]
            outside = [r for r in picked if r not in self._allowed_roles]
            if outside:
                reason = (f"role(s) {', '.join(outside)} not offered by this "
                          f"invite; allowed: {', '.join(self._allowed_roles)}")
                log.warning("enrollment refused: %s", reason)
                self._status(door.mark_door_attempt, peer_ip, reason)
                _send_msg(conn, {"v": 1, "ok": False, "error": "role not offered",
                                 "reason": reason,
                                 "attempts_remaining": attempts_left - 1})
                return None
            caps += [f"role:{r}" for r in picked]
            caps = list(dict.fromkeys(caps))          # de-dup, order-preserving

        # Issue CA-signed credential. A ValueError here is a refusal (revoked
        # id, or hostname already taken) — report it cleanly to the joiner
        # rather than as an internal error.
        # Whether this id was known BEFORE this attempt decides the rollback
        # below: issue() notes the hostname claim (the just-issued overlay),
        # and if the enrollment then fails before the joiner receives its
        # credential, a brand-new claim must be rolled back — or a ghost
        # squats the name and every retry from a fresh identity (a purged
        # and re-joined machine) is refused with "hostname already in use".
        was_registered = self._ca.node_info(id_pub_bytes) is not None
        try:
            cred = self._ca.issue(id_pub_bytes, wg_pub_bytes, hostname, caps)
        except ValueError as e:
            log.warning("enrollment refused: %s", e)
            self._status(door.mark_door_attempt, peer_ip, str(e))
            _send_msg(conn, {"v": 1, "ok": False, "error": "enrollment refused",
                             "reason": str(e),
                             "attempts_remaining": attempts_left - 1})
            return None

        # Add new node as a peer on the main WG interface so it can establish
        # its tunnel and push its NodeRecord to the anchor on first startup.
        overlay_addr = derive_addr(id_pub_bytes)
        wg_pub_b64 = base64.b64encode(wg_pub_bytes).decode()
        from subprocess import CalledProcessError
        from . import audit
        try:
            with audit.context(f"enroll: +peer {hostname} [{overlay_addr}] from {peer_ip}"):
                wgmod.set_peer(self._wg_iface, wg_pub_b64, overlay_addr)
        except CalledProcessError:
            # Almost always: the mesh interface is gone (a purge/re-create ran
            # under this daemon). Tell the joiner something actionable, not a
            # raw command dump. The reconcile loop self-heals the interface
            # within one cycle, so an immediate retry usually succeeds; an anchor
            # restart is the fallback.
            # Roll back the hostname claim this failed attempt created: the
            # joiner never received the credential, so the claim only squats
            # the name (field bug: a re-keyed retry got "hostname already in
            # use" from its own failed first attempt). discard_recent, not
            # forget_node: nothing was replicated yet, so there is nothing to
            # tombstone — and a pre-existing membership (re-enroll of a known
            # id, whose record IS replicated) is left alone.
            if not was_registered:
                try:
                    self._ca.discard_recent(id_pub_bytes)
                except Exception as e:  # noqa: BLE001
                    log.warning("rollback of failed enrollment failed: %s", e)
            reason = (f"the anchor could not add you as a WireGuard peer — its mesh "
                      f"interface {self._wg_iface!r} is missing or broken. It "
                      f"should self-heal within seconds: retry this token. If it "
                      f"keeps failing, restart the anchor daemon and retry.")
            log.error("enroll: peer install on %s failed for %s", self._wg_iface, hostname)
            self._status(door.mark_door_attempt, peer_ip,
                         f"peer install failed: {self._wg_iface} missing/broken")
            _send_msg(conn, {"v": 1, "ok": False, "error": "anchor data-plane failure",
                             "reason": reason,
                             "attempts_remaining": attempts_left - 1})
            return None
        # First-class membership event, symmetric with event=leave/event=revoke:
        # the command trail above records the wg surgery, this records the
        # SO-WHAT — `grep 'event='` on audit.log reads the membership history.
        audit.event("enroll", node=hostname, id=id_pub_bytes.hex()[:16],
                    addr=overlay_addr, peer_ip=peer_ip,
                    reenroll=was_registered)
        log.info("enrolled %s  addr=%s", hostname, overlay_addr)
        self._status(door.mark_door_enrolled, peer_ip, hostname)
        return cred

    def _send_credential(self, conn, cred) -> None:
        """The success reply: the credential + the anchor's own NodeRecord, so
        the new node can pre-seed its directory and configure seeds using the
        overlay address. If this window carried a failover blob, hand it to the
        new standby now."""
        anchor_record = self._directory.get(self._node_keys.id_pub_hex)
        reply = {
            "v": 1,
            "ok": True,
            "credential": cred.to_dict(),
            "anchor_record": anchor_record.to_dict() if anchor_record else None,
            "control_port": self._control_port,
        }
        if self._mesh_domain:
            reply["mesh_domain"] = self._mesh_domain
        if self._failover_blob:
            reply["failover_blob"] = self._failover_blob
        # PQ secrets ride the door reply: the door tunnel's own PSK is derived
        # from the out-of-band join token, so this handoff is quantum-safe —
        # a new member is pq-ready from its first daemon run, no extra step.
        # An old joiner ignores the key; an anchor holding no secrets sends none.
        if self._data_dir is not None:
            from . import pq as _pq
            secrets = _pq.load_secrets(self._data_dir)
            if secrets:
                reply["pq_shares"] = [_pq.encode_share(e, s)
                                      for e, s in sorted(secrets.items())]
        # its very first daemon run enforces the real grant table, with no
        # implicit-open window before its first directory sync.
        if self._data_dir is not None:
            from .policy import POLICY_BASENAME
            try:
                import json as _json
                reply["policy"] = _json.loads(
                    (self._data_dir / POLICY_BASENAME).read_text())
            except (FileNotFoundError, ValueError, OSError):
                pass
        _send_msg(conn, reply)

    def _receive_first_record(self, conn) -> None:
        """Second leg, BEST-EFFORT by design: the node builds + signs its
        NodeRecord (embedding the credential we just issued) and sends it here;
        we merge it so the reconcile loop keeps the peer we installed. Doing it
        on the door tunnel means the control plane never listens on the door
        interface. Nothing here can fail the enrollment — the credential is
        already issued and the reply sent; an older node simply doesn't send a
        record and publishes once its overlay tunnel is up.

        This runs AFTER the credential was issued and the reply sent, so nothing
        here may propagate: the accept loop would mis-count a completed
        enrollment as a failed attempt (door left open, success never set). So
        every failure is swallowed — but the two kinds are told apart:
        expected peer/IO/verification failures are quiet, an internal bug is
        LOUD (traceback), never a soft warning that reads like a peer hiccup."""
        from .wire import NodeRecord
        try:
            rec_msg = _recv_msg(conn)
        except (OSError, ValueError):
            return              # older node / laggy or truncated recv — already succeeded
        except Exception:
            log.error("door record recv hit an unexpected error — this is a bug; "
                      "enrollment already succeeded", exc_info=True)
            return
        try:
            record = NodeRecord.from_dict(rec_msg["record"])
            record.verify(self._get_ca_pubs(), self._get_revoked())
            self._directory.merge([record])
            if self._cache_path is not None:
                self._directory.save(self._cache_path)
            log.info("door-published record for %s", record.hostname)
            _send_msg(conn, {"v": 1, "ok": True})
        except (OSError, ValueError, KeyError) as e:
            # A bad/unverifiable record or a dropped reply socket — expected.
            log.warning("door record publish rejected: %s", e)
            try:
                _send_msg(conn, {"v": 1, "ok": False, "error": str(e)})
            except Exception:
                pass
        except Exception:
            # A bug, not a bad record — loud, but still swallowed (see above).
            log.error("door record publish hit an unexpected error — this is a "
                      "bug; enrollment already succeeded", exc_info=True)


# ---------------------------------------------------------------------------
# DoorWatcher
# ---------------------------------------------------------------------------

class DoorWatcher(Loop):
    """
    Polls data_dir/door_window.json every poll_interval seconds.
    Starts an EnrollServer when a valid window is found; cleans up when it expires.
    """

    def __init__(
        self,
        ctx: "EnrollContext",
        poll_interval: float = 5.0,
        door_port: "int | None" = None,
    ) -> None:
        # The DoorWatcher holds the mesh-scoped context and forwards it to each
        # EnrollServer it starts; it only reads ctx.data_dir itself (the window
        # file lives there). door_port is DoorWatcher-only: needed to re-erect
        # the door interface for a STANDING window after a reboot (the window
        # persists; the kernel interface doesn't).
        self._ctx = ctx
        self._data_dir = ctx.data_dir
        self._door_port = door_port
        self._enroll: EnrollServer | None = None
        self._lock = threading.Lock()
        # Fingerprint of the door window file we are currently serving, so a
        # superseding `gw invite` (e.g. single-use → --standing) causes a rebind.
        self._window_fp: "str | None" = None
        super().__init__(poll_interval, "door-watcher")

    # run()/start() come from Loop; stop() also downs the live enroll server.
    def stop(self) -> None:
        super().stop()
        with self._lock:
            if self._enroll:
                self._enroll.stop()

    def _tick(self) -> None:
        """Absent window → clean up; expired → close; live window changed or
        not yet served → start/rebind an EnrollServer for it."""
        window_path = self._data_dir / "door_window.json"

        if not window_path.exists():
            self._clear_enroll()
            self._window_fp = None
            return

        try:
            data = json.loads(window_path.read_text())
        except Exception as e:
            log.debug("door_window.json unreadable: %s", e)
            return
        win = door.parse_window(data)
        if win is None:
            log.debug("door_window.json malformed; ignoring")
            return

        # Canonical fingerprint so a superseding `gw invite` invalidates the
        # in-memory server and the new door/status is picked up immediately.
        new_fp = json.dumps(data, sort_keys=True, separators=(",", ":"))

        if not win.live():
            log.info("door window expired, cleaning up")
            self._clear_enroll()
            self._window_fp = None
            window_path.unlink(missing_ok=True)
            try:
                door.mark_door_closed(self._data_dir, "expired")
            except Exception as e:  # noqa: BLE001
                log.debug("door status update failed: %s", e)
            return

        if self._enroll is not None and new_fp != self._window_fp:
            log.info("door window superseded; restarting enroll server")
            self._stop_server()

        self._start_server(win, window_path)
        self._window_fp = new_fp

    def _start_server(self, win: "door.Window", window_path: Path) -> None:
        """Start the EnrollServer for a live window (no-op if one is running).
        For a STANDING window, first re-erect the door interface if a reboot
        took it (the window persists; kernel state doesn't)."""
        standing = win.standing
        with self._lock:
            if self._enroll is not None:
                return  # already running

            if standing and win.guest_pub and win.psk:
                from . import wg as wgmod
                if not wgmod.interface_exists(DOOR_IFACE):
                    log.info("standing door: re-erecting %s", DOOR_IFACE)
                    try:
                        from . import audit
                        with audit.context("standing door: re-erect after reboot"):
                            wgmod.ensure_anchor_door_interface(
                                self._data_dir / "door.key", win.guest_pub,
                                win.psk, self._door_port)
                    except Exception as e:
                        log.error("standing door: could not re-erect %s: %s — "
                                  "will retry next tick", DOOR_IFACE, e)
                        return

            remaining = (None if standing else
                         (win.expires - dt.datetime.now(_UTC)).total_seconds())
            expires_str = win.expires_str   # a window's session identity (on_done)
            window_caps = win.caps          # BASE grant authorized at `gw invite`
            window_menu = win.allowed_roles  # role menu joiners may self-select
            window_hostname = win.hostname  # pinned at invite, or None

            def on_done(reason: str = "superseded"):
                # A completed single-use enrollment ("enrolled") CONSUMES the
                # window on disk, whatever it now holds: the door interface
                # always carries the LATEST invite's keys, so the join can
                # only have ridden the current window's token. Deleting only
                # a byte-identical window wedged the door OPEN: when the file
                # changed between this server's start and the join (an invite
                # landing inside the watcher's tick gap), the live window was
                # left behind, the next tick started a new server on it, and
                # every later enrollment was served one window behind —
                # mismatching forever, the interface never torn down. The
                # cost of consuming: an invite minted in the instant between
                # the join and this callback dies unused (re-invite; warned
                # below). Every other close reason keeps the conservative
                # rule — only the window this server was started from may be
                # deleted. A STANDING window on disk is never deleted here:
                # it must survive server exits (it re-opens the door on the
                # next boot).
                if not standing:
                    current, unreadable = None, False
                    try:
                        current = json.loads(window_path.read_text())
                    except FileNotFoundError:
                        pass
                    except Exception:
                        unreadable = True
                    if unreadable or (
                            current is not None
                            and current.get("expires") == expires_str):
                        window_path.unlink(missing_ok=True)
                    elif (reason == "enrolled" and current is not None
                          and not current.get("standing")):
                        log.warning(
                            "door window changed under a completing "
                            "enrollment — consumed it with the enrollment; "
                            "if that was a fresh `gw invite`, its token is "
                            "dead: run `gw invite` again")
                        window_path.unlink(missing_ok=True)
                with self._lock:
                    # A LATE callback from a superseded server must not
                    # clobber its successor's registration (the orphaned
                    # successor would never be stopped, and the next tick
                    # would stack another server on the same port).
                    if self._enroll is srv:
                        self._enroll = None
                if standing:
                    log.info("standing door: enroll server stopped")
                else:
                    log.info("door window closed (%s)", reason)

            srv = EnrollServer(
                self._ctx, on_done,
                timeout_secs=remaining,
                caps=window_caps,
                allowed_roles=window_menu,
                pinned_hostname=window_hostname,
                standing=standing,
                failover_blob=win.failover_blob,
            )
            try:
                door.mark_door_opened(self._data_dir, expires_str, caps=window_caps,
                                      allowed_roles=window_menu,
                                      pinned_hostname=window_hostname,
                                      standing=standing)
            except Exception as e:  # noqa: BLE001
                log.debug("door status update failed: %s", e)
            srv.start()
            self._enroll = srv
            if standing:
                log.info("standing door window detected, enroll server started")
            else:
                log.info("door window detected, enroll server started (%.0fs remaining)",
                         remaining)

    def _stop_server(self) -> None:
        """Stop the running EnrollServer without tearing down the door interface.
        Used when the window file is superseded (new `gw invite`) and the new
        interface is already in place from the invite path."""
        with self._lock:
            if self._enroll:
                self._enroll.stop()
                self._enroll = None

    def _clear_enroll(self) -> None:
        with self._lock:
            if self._enroll:
                self._enroll.stop()
                self._enroll = None
        _destroy_door()


def _destroy_door() -> None:
    from . import wg as wgmod
    wgmod.destroy_interface(DOOR_IFACE)
