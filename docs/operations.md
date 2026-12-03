# Operations

## Moving the anchor

**The normal move is a file copy.** Anchor authority lives in the [anchor
file](anchor.md) — `sudo gw anchor export` on a holder, copy it over your own
channel, `sudo gw anchor adopt` on the destination. The destination starts
serving immediately (several holders can serve at once), the source keeps
serving until you `sudo gw anchor drop` it, and no node's configuration
changes at any point: the fleet discovers holders from the directory.

Everything below is for the *other* kind of move — the **re-root**, where you
swap which CA **key** the fleet trusts. You need it when a holder (or a copy
of the anchor file) is no longer *trusted* — deleting a copy proves nothing
about other copies, so a compromised machine forces a key rotation.

## Re-root (rotating the CA key)

No key is forever-critical: `trusted_pubs` is a **set**, so you trust the old
and new CA during an overlap and the move is non-disruptive.

The CA private key never moves: the new anchor generates its own key, and you push
the new *public* key into every node's `trusted_pubs`. Migrating from anchor **A**
to a new node **B**:

1. **Enroll B as an ordinary node** (`gw join …`) and start it — so it's a
   reachable mesh member every node can renew against over the overlay.
2. **Promote B:** `sudo gw anchor-promote` generates B's own CA key and flips it to
   `role=anchor` (keeping trust in A), printing B's CA pubkey + control endpoint;
   then `sudo gw run`, and B serves the control plane on its own overlay address.
3. **On every node** (Ansible): add B's CA pubkey to `[ca] trusted_pubs` (keep
   A's) and repoint `root_url` + `seeds` to B; restart the daemon. The fleet now
   trusts A **and** B — this is the overlap.
4. **Nodes renew under B.** B never enrolled them, but re-issues from each node's
   still-trusted directory record (hostname/caps are CA-attested) — nothing to
   copy. `sudo gw renew-all` on B pulls the fleet over promptly. Re-apply any
   `gw revoke` on B first (a fresh CA doesn't inherit A's revoke list).
5. **Once every node holds a B-signed credential,** drop A's CA pubkey from
   `trusted_pubs` fleet-wide, then decommission A.

Throughout, **A and B both run as anchors** — that's the point of the overlap, and
there's no clash: each anchor's control plane binds to its *own* overlay address
(the hash of its own identity key), the fleet trusts both CAs at once, and the
directory is eventually-consistent (records merge by highest sequence number, and
each node renews against the one anchor its `root_url` points at). Existing tunnels
stay up throughout (the data plane never depends on the anchor), so the handover is
non-disruptive. Plan the overlap to last at least one credential TTL so every node
renews under B in time. See [operations.md](operations.md) for the full graceful vs
emergency (compromised/lost-key) procedures.


## Runbook (SOPs)

Disaster SOPs for a greasewood fleet. Commands assume the default
`/etc/greasewood_myfleet.toml` and data dir `/var/lib/greasewood`. Read
[security.md](security.md) for the trust model these procedures rest on.

## First, debug it: explain → diagnose → narrate

Before any recovery, find out what's actually wrong. Three instruments, in
escalating depth — start at the top:

```
gw explain bb --since 2d    # the STORY: what happened + what the record says now
sudo gw diagnose bb         # the LIVE PROBE: actively test the pair, as root
gw narrate --peer bb        # the MICROSCOPE: every command executed, verbatim
```

**`gw explain`** (no root) merges what this machine witnessed, what the mesh
decided (revokes/leaves/role changes replicate, so they show up here even
when another holder decided them), the credential history, and peers'
endpoint testimony into one timeline plus a current-state verdict. Most
questions — "why did bb disappear?", "did that role change land?", "is its
advertised endpoint real?" — end here.

**`gw diagnose`** is the **pairwise, active** tool: it lays up to two named
nodes plus the anchor side by side and explains, per pair, whether a tunnel
can form *right now* — live pings, firewall directionality, the path-MTU
blackhole probe. Reach for it when explain's story says things *should*
work but packets say otherwise. (Fleet-wide link state is `gw watch`;
diagnose is the focused deep-dive.)

```
sudo gw diagnose            # this host ↔ the anchor
sudo gw diagnose db01       # this host ↔ db01   (+ anchor as reference)
sudo gw diagnose db01 web1  # db01 ↔ web1        (+ anchor as reference)
```

**`gw narrate`** translates the raw audit trail — every `ip`/`wg`/`nft`
command, exit code, and reason — when you need the exact operation a story
line summarized (explain's failure markers point you there).

The comparison table shows each node's overlay/underlay addresses, reachability,
roles, credential, and firewall for the mesh UDP port. **Only this host's
firewall is directly known**; a peer's is *inferred `OPEN`* when a handshake has
been observed (packets flowing prove its whole inbound path — host firewall,
any router/NAT, and daemon), and shown `???` otherwise. Run it **on the node
that's misbehaving** (or on the anchor, which has live handshakes to prove each
node's reachability).

The per-pair verdict reads out the **directionality** — who can dial whom — and
the live status. When a pair involves this host and there's no handshake, it
localizes the block, e.g.:

| Verdict says | Meaning | Likely fix |
|--------------|---------|------------|
| `● LINKED (handshake Ns ago)` | Healthy tunnel; the peer's firewall/router are inferred OPEN. | — |
| `no handshake` + "our host firewall OPEN … suspect an UPSTREAM router/NAT" | Our port is open locally but the peer can't reach us. | Check the upstream router/NAT port-forward for the mesh UDP port; confirm the peer's daemon/outbound. |
| `no handshake` + "our host firewall CLOSED … OPEN it" | This host's own firewall blocks the port. | Open the mesh UDP port (create/join printed the rule). |
| `no handshake` + "we can dial X but it isn't answering" | The remote isn't responding. | Check X's host firewall + upstream forward, and that its daemon is up (`gw diagnose` on X shows its own firewall). |
| `✗ policy: no grant connects their roles` | They won't peer by design. | Add a grant to grants.toml and `gw policy apply`. |
| `✗ no dialable direction (both outbound-only)` | Neither advertises an endpoint. | Give at least one an advertised endpoint (`[node] endpoints`, or `--endpoint` at join). |
| credential `✗ EXPIRED` / `✗ untrusted CA` / `✗ REVOKED` | Bad credential. | Renewal/clock (expired); `[ca] trusted_pubs` after a re-root (untrusted); expected (revoked). |

A LINKED pair involving this host also gets a **path-MTU blackhole** check (small
pings pass but full-size packets are dropped — the "TLS hangs but ping works"
failure); it reports the fix if it fires.

## What to back up

**Use `sudo gw anchor-backup` (any holder).** It writes ONE passphrase-encrypted
file (AES-GCM, scrypt-derived key) containing the whole anchor state — the
[anchor file](anchor.md) (CA + door keys), `statements.json` (the replicated
membership decisions), `revoked.json`, and the holder's own node identity
(`id_priv.pem`/`wg.key`, so a restore keeps its overlay address). Per-node
membership itself needs no backing up: every node's hostname/caps ride in its
replicated record, rebuilt from any member on the first sync. Move that file **offline**. The passphrase comes
from a prompt, or `$GW_BACKUP_PASSPHRASE` for a cron job:

```
sudo GW_BACKUP_PASSPHRASE=… gw anchor-backup --out /secure/offline/anchor.gwbk
```

Anyone with the file **and** the passphrase can impersonate your CA, so guard
both. The passphrase is the *single* factor protecting the CA key at rest — use
a long, high-entropy one (a diceware phrase); `gw anchor-backup` warns on a short
one. Test-restore it (`gw anchor-restore … --data-dir /tmp/verify`) before you rely
on it.

> **`GW_BACKUP_PASSPHRASE` in the environment is readable** by root and, on many
> systems, visible in `/proc/<pid>/environ` and process listings — and it may
> land in shell history or a CI log. Use it only for unattended/cron backups,
> and prefer sourcing it from a secrets manager rather than an inline
> assignment. For interactive backups, omit it and let `gw anchor-backup` prompt.

The pieces, if you back up by hand instead:
- **`/var/lib/greasewood/ca.key`** (anchor only) — the one irreplaceable secret;
  losing it means re-rooting the whole fleet.
- The CA public key / `[ca] trusted_pubs` — also kept in every node's config.
- `/var/lib/greasewood/statements.json` — replicated membership decisions (revoke/tombstone/setcaps).
- `/var/lib/greasewood/revoked.json` and `/var/lib/greasewood/door.key` (anchor).

`id_priv.pem` / `wg.key` on a node are **not** worth backing up — recover a lost
node by enrolling a fresh one (new identity).

---

## SOP: upgrade greasewood without dropping the mesh

**The upgrade is near-seamless, by design.** WireGuard lives in the kernel; the
`gw` daemon is only its control plane (reconcile, sync, renewal). Two facts make
an upgrade low-risk:

- Replacing the package files does **not** touch the running daemon — it already
  imported the old code and keeps running until you restart it.
- On restart the daemon **reuses** the existing interface (it never tears the
  mesh interface down on stop), so the kernel keeps forwarding tunnel traffic
  the whole time. Established peer sessions survive; only the control-plane
  loops blip for a second.

Do it in this order:

1. **Read the release notes** for wire/config/format changes. greasewood is
   early-stage and carries **no backward-compat shims** — a token/config/record
   format change means the fleet must move to compatible versions together (the
   directory sync tolerates old/new shapes, but join tokens and configs may not).
2. **Back up the config** (and, on the anchor, the CA — see above):
   `cp /etc/greasewood_<mesh>.toml /etc/greasewood_<mesh>.toml.bak`.
3. **Upgrade in place** — same environment, so the service unit's `ExecStart`
   path to `gw` stays valid:
   ```
   sudo pip install -U greasewood      # or: pipx upgrade greasewood
   #   from a source checkout instead:  git pull && sudo pip install .
   gw --version                         # confirm the new version
   ```
   The running daemon is unaffected at this point.
4. **Sanity-check the new binary before restarting** — it reads the config with
   the *new* code, so a config-format problem shows up here, not mid-restart:
   ```
   gw -c /etc/greasewood_<mesh>.toml status
   ```
5. **Restart to apply**, once per mesh (live tunnels survive):
   ```
   sudo systemctl restart greasewood@<mesh>     # or: 'greasewood@*' for all
   gw watch --snapshot                          # links still up?
   sudo journalctl -u greasewood@<mesh> -n 30   # clean start, no crash loop?
   ```
6. **Roll out gradually.** Upgrade and verify **one node first**, then the rest.
   The anchor can be upgraded anytime — nodes run from cache while it restarts
   (offline-tolerant), so there's no fleet-wide window from the anchor alone.

**The fleet, without ten SSH sessions:** once a holder is upgraded and verified
(steps 1–5 — it is the canary), announce the release from it:

```
sudo gw upgrade-all
```

That mints one CA-signed statement pinning the version and the sha256 of its
published tarball, replicated over the ordinary statement gossip. Every node
with `auto_upgrade = true` under `[network]` (opt-in, default off) downloads
that exact artifact on its next directory pull, verifies the hash, reinstalls
(fetch-before-uninstall, same as `gw upgrade`), and restarts its daemon after
a short jitter so the fleet doesn't restart in the same second; an offline
node acts when it returns. Nodes without the opt-in — and brew Macs, distro
packages, dev checkouts — show the announcement in `gw watch` and wait for
you. The roster says in advance which is which: machines that will follow
the announcement carry a ✓ in the `auto` column of `gw watch` (the
*effective* state — a Mac or non-pipx install never shows it, whatever its
config says), so what's left after an `upgrade-all` is exactly the unchecked
rows. The trust delta is stated plainly in [Security](security.md): with
auto_upgrade on, whoever holds the anchor file can cause that node to install
a release they pin — the signal cannot express anything else.

**Rollback:** `sudo pip install greasewood==<old-version>` then restart. Because
the live process is untouched until you restart, if the new `gw` CLI misbehaves
you can downgrade *before* restarting and never disturb the tunnel at all.

Notes:
- **Don't move the binary.** Upgrading in the same venv/pipx keeps the `gw` path
  the service unit was written with. A reinstall that relocates `gw` leaves
  `ExecStart` pointing at the old path — re-point the unit, or reinstall in the
  original environment.
- **On OpenRC (Alpine)?** `sudo rc-service greasewood.<mesh> restart` — the
  daemon is managed the same way, just under `supervise-daemon` instead of
  systemd (no exec sandbox there, so it runs as unconfined root).
- **No supported init?** Restart your `gw … run` process by hand; the interface
  survives the same way.
- Avoid upgrading the anchor while a `gw invite` window is open — the restart
  closes the door; re-invite afterward.

---

## SOP: node identity compromised

The node's `id_priv` leaked. The attacker can impersonate *that node only*.

1. On the anchor: `sudo gw revoke <node>` — where `<node>` is the node's
   **hostname** (`db01`), its full `<host>.<mesh_domain>` mesh name, or its
   64-char `id_pub` hex. This takes effect **live** — the anchor immediately
   refuses its renew/publish, evicts it locally, **and frees its hostname for
   reuse**; other nodes drop it within one credential TTL as its credential
   expires. (A raw id hex is honored even if the node was already forgotten.)
2. Re-provision a replacement with a **fresh identity** (`gw join <new-token>`).

> `gw renew-all` does **not** speed this up. Renewal refreshes each node's *own*
> credential and carries no information about *other* nodes — a peer drops the
> revoked node only when *its* credential expires (nodes hold no revoke list; only
> the anchor does). Revocation is deliberately anchored to expiry, a property every
> verifier checks independently, rather than to a signal nodes must choose to act
> on — so it's guaranteed regardless of who is online or cooperating. Coupling it
> to `renew-all` would make it only as strong as the least-cooperative node. To
> tighten the window, shorten `credential_ttl`.

`gw watch` on the anchor shows identities; `gw diagnose` confirms the peer drops.

## SOP: node lost / decommissioned (not compromised)

Three ways out, by who is holding the keyboard:

- **On the node itself (preferred): `sudo gw leave`.** The node removes
  ITSELF from the anchor — hostname freed immediately, renewals refused —
  with nobody logging into the anchor at all. It then stops its own daemon
  and interface; local keys/config stay until a `sudo gw purge`. Requires the
  anchor reachable (the request is authenticated by the node's identity key
  and delivered over the tunnel).
- **On the anchor: `sudo gw revoke <hostname>`** — for a node you can't or
  don't trust to cooperate; also releases the hostname.
- **Nowhere: do nothing.** Its credential lapses within one TTL, peers remove
  it, and the anchor's drop-grace sweep eventually frees the name.

All three share the same fleet-wide bound: peers keep their tunnel to the
departed node until its credential expires. `leave` and `revoke` differ only
in who acts and whether the id is blacklisted — a left node can re-enroll
with a fresh invite; a revoked one cannot renew ever.

## SOP: open access through the grant table (SSH, or any service)

A fresh anchor ships **default-closed**: `<data_dir>/grants.toml` holds one
grant, `admin -> anchor,node : tcp/22`, so the anchor (it holds `role:admin`)
can SSH every node, but **nodes cannot reach each other**. Everything else is
opened by editing that file and applying it. The one-command path is
`sudo gw policy edit` — it finds the file, opens your editor, validates on
save, and offers the apply preview; or edit by hand and run
`sudo gw policy apply` (either way the apply previews the tunnel/grant delta
and asks to confirm before signing).

**Give an operator workstation SSH to the whole fleet** — tag it `role:admin`;
the shipped grant then covers it (no policy edit needed):

```bash
# on the anchor: mint an invite that lands the box in role:admin
sudo gw invite --roles admin
# ...or promote an already-enrolled node (effective at its next renewal; --now to expedite)
sudo gw set-roles laptop admin --now
```

`admin` opens SSH *over the overlay only* — every grant rule is scoped to the
mesh interface, so your underlay firewall never sees it (the whole point of the
SSH-on-overlay / WG-only-on-underlay posture).

**Open a real service** (e.g. web + worker nodes reach an api node on 8000) —
add a grant and apply:

```bash
sudo $EDITOR "$(ls -d /var/lib/greasewood_*)"/grants.toml   # add [[grant]] from=["web"] to=["api"] ports=["tcp/8000"]
sudo gw policy apply                                        # preview → confirm → sign + publish
```

Reserved roles: `anchor` (single-member, the anchor itself) and `*` (reach-all)
can't be assigned to a node — `gw invite/set-roles/set-caps` refuse them. Full
reference and the other baselines (fully open, lateral SSH) live commented in
`grants.toml.example`.

## SOP: lost door key (`door.key`)

Outstanding join tokens embed the anchor's door public key, so they break if the key
changes — but the door key is otherwise disposable.

1. `sudo rm /var/lib/greasewood/door.key`
2. The next `gw invite` regenerates it. **Re-issue every outstanding token** — old
   ones no longer work.

## SOP: move the CA to a new key (re-root)

> **Just moving the anchor to another box?** If you're keeping the *same* CA (a
> hardware refresh / migration, not a key rotation), you want a **transfer**, not
> a re-root — one command, no fleet trust change: see *transfer the anchor to
> another host* below. Re-root (here) is for changing the CA **key itself**.

A re-root (new CA **key**): get the fleet to trust a new CA key, re-issue every
node under it, drop the old key. `trusted_pubs` is a *set*, so you trust both
during an overlap window and it's non-disruptive.

### Graceful migration (old CA still available) — anchor A → anchor B

The key requirement: **B must be a reachable mesh member and must trust A during
the overlap**, so existing nodes can renew against it over the overlay. That's
exactly what `anchor-promote` gives you (promote an enrolled node — don't
`create` a fresh, unreachable host for this).

1. **Enroll B as an ordinary node** in the current mesh (`gw join …`) and start
   it. It now has an overlay address every node can reach.
2. **On B: `sudo gw anchor-promote`.** It generates B's own CA, sets `role=anchor`, and
   keeps trusting A (its `trusted_pubs` becomes `[A, B]`). Restart the daemon
   (`sudo gw run`) — B now serves the control plane on its overlay address. Note
   the printed **B CA pubkey** and **anchor endpoint**.
3. **On every node** (Ansible): add B's CA pubkey to `[ca] trusted_pubs` (keep
   A's), and repoint `root_url` + `seeds` to B's overlay control URL. Restart the
   daemon. The fleet now trusts A *and* B — this is the overlap window.
4. **Nodes renew under B.** B never enrolled them, so it has no local `nodes/`
   info — but it **re-issues from each node's still-trusted directory record** (the
   hostname/caps are CA-attested in the credential), so there's nothing to copy.
   Left alone, nodes renew at ~half the TTL, so the overlap would have to last
   **at least one credential TTL**. To compress that, run **`sudo gw renew-all` on
   B**: it advertises `renew_after=now`, and every cooperating node re-issues under
   B within a poll interval + jitter (the jitter window scales with fleet size, so
   size the overlap to comfortably exceed it). An offline node re-issues when it
   returns — so still confirm every node holds a B-signed credential before step 6.
5. **Carry over revocations:** a fresh CA doesn't inherit A's revoke list. Re-run
   `gw revoke <id>` on B for anything revoked on A **before** dropping A (else the
   re-issue-from-record fallback would revive it).
6. Once every node holds a B-signed credential, **drop A's CA pubkey** from
   `trusted_pubs` fleet-wide, then decommission A.

### Emergency (old CA lost or compromised)

You can't rely on the old trust (lost), or must eject the old key fast
(compromised). Stand up a new CA (`gw create` fresh, or `anchor-promote`), add
its key to `trusted_pubs` fleet-wide, and:

- **Compromised:** the attacker can mint valid creds until the old key is gone
  from *every* node's `trusted_pubs`, and `gw revoke` can't stop the CA itself.
  **Remove the compromised key immediately** — the overlap is the attacker's
  window, so make it short. Nodes whose creds already lapsed **re-join** under the
  new anchor with fresh tokens (`gw join`).
- **Lost:** creds keep working until they expire; migrate (renew or re-join under
  the new anchor) within one credential TTL.

Avoid the lost-key case entirely: **back up `ca.key` encrypted and offline** (then
a dead anchor is a *restore*, not a re-root — see below), and keep `trusted_pubs` a
set so you always have an overlap path.

## SOP: rename a mesh (`gw rename-mesh`)

A mesh's name is one thing everywhere: its domain (`<name>.internal`), and — on
each host — its config (`/etc/greasewood_<name>.toml`), data dir
(`/var/lib/greasewood_<name>`), interface (`gw-<name>`), and service
(`greasewood@<name>`). `gw rename-mesh <new>` moves all of them together, so
they never drift apart. It is **operator-driven on every host** — a rare,
deliberate fleet change, not something the daemon does to itself.

1. **On the anchor:** `sudo gw rename-mesh <new-name>`. This migrates the anchor's own
   artifacts, starts advertising the new domain in `GET /directory`, and starts
   a **grace window** (one credential TTL) during which the anchor keeps resolving
   both old and new names.

2. **Each member, on its next directory poll**, notices the anchor's domain no
   longer matches its own and records it — `gw watch` then shows, loudly:
   `rename: ⚠ the anchor renamed this mesh <old> → <new>. Migrate: sudo gw
   rename-mesh <new>`. (An un-migrated member keeps working — peering is by
   identity, not name — it's just naming-inconsistent with the fleet until you
   migrate it.)

3. **On each member:** `sudo gw rename-mesh <new-name>`. Same migration locally,
   plus its own grace window. Do them at your leisure inside the grace TTL; both
   names resolve and both verify in TLS throughout (the daemon issues dual-SAN
   certs and keeps a dual `/etc/hosts` block during grace).

4. **The one manual step nothing can automate:** update **client connection
   strings / app configs** from `<host>.<old>` to `<host>.<new>`. Do this
   *after* the cert has rolled to dual-SAN (check `gw cert-status`), any time
   inside the grace window — both names work until it ends.

5. **After grace**, old names stop resolving (a straggler dialing `<host>.<old>`
   fails at *name resolution*, cleanly, not with a cryptic cert error) and the
   next cert renewal drops the old SAN.

Notes: new join tokens carry the new name immediately, so nodes enrolled
mid-rename land on the new domain directly. `--interface` is the one artifact
that can collide after the 15-char kernel truncation for very long names —
`rename-mesh` refuses loudly and tells you to pass an explicit interface if so.

## SOP: transfer the anchor to another host (planned) — `gw anchor-transfer`

Moving a *healthy* anchor to a new box (hardware refresh, migration) is a
**same-CA transfer, not a re-root** — the target ASSUMES this anchor's identity
(CA + registry + overlay address), so the fleet reconnects to it automatically
with no `trusted_pubs`/`root_url` change. One command orchestrates it over SSH:

```
sudo gw anchor-transfer newbox.example.com
# or: sudo gw anchor-transfer user@10.0.0.9 --ssh-opts '-p 2222 -i ~/.ssh/id'
```

**SSH is the transport by design.** The encrypted state rides *your* channel, so
the CA never touches the greasewood wire — the "no CA over the mesh" property
holds.

**Use the target's UNDERLAY (out-of-band) address — not its overlay/mesh
address.** The target assumes this anchor's overlay *identity and address*, so
the handoff can't ride the overlay it's changing: the address would move out from
under the SSH connection mid-transfer, and both hosts would briefly claim it (the
command refuses an obviously-overlay destination). This is the right posture for
a root-of-trust move anyway — you want an out-of-band channel that doesn't depend
on the mesh you're reconfiguring. **If you run overlay-only SSH** (the ideal
posture — only the WireGuard port open on the underlay), open underlay SSH to the
target for the rare transfer window, then close it again.

What it does, in order (nothing changes until every preflight passes):
1. checks the target is SSH-reachable, has `gw` installed, and holds no anchor;
2. streams the encrypted backup (`anchor-backup - | ssh … anchor-restore -`) and
   copies your config over;
3. **hands off** — stops the anchor here, starts it on the target, verifies it
   came up. If it doesn't, it **rolls back** (restarts the local anchor), so a
   failed transfer never leaves you anchorless. There is only ever one live anchor.

On success this host is **stopped and disabled** (won't auto-start as a second
anchor); decommission it with `sudo gw purge`, or keep it as a cold standby.

Requirements: greasewood installed on the target, **systemd on both**, and
**passwordless sudo** to the target. No systemd? Do it by hand — the command
prints the manual pipe (`anchor-backup - | ssh … anchor-restore -`, copy the
config, stop here, start there). The same DNS-name advice as the destroyed-anchor
SOP below applies if the target lands on a new IP.

## SOP: anchor host destroyed (disk gone)

- **You have a `gw anchor-backup` archive:** on the replacement host,
  `sudo gw anchor-restore anchor.gwbk --data-dir /var/lib/greasewood`, write
  `/etc/greasewood_myfleet.toml` (role = anchor, `ca_key_file` pointing at the restored
  `ca.key`), then `gw run`. This is a **restore, not a re-root**: same CA key →
  same trust, so existing nodes keep trusting it with no `trusted_pubs` change.
  The restore refuses to overwrite an existing `ca.key` unless you pass
  `--force`. Nodes reconnect on their next sync (~20s); because the anchor isn't in
  the data path, node↔node tunnels never went down — you just need to be back
  within one credential TTL so nothing expired. (The backup includes the anchor's
  own `id_priv`/`wg.key`, so the replacement comes up on the *same* overlay
  address — address-based `seeds`/`root_url` keep working with no edits.)
- **No backup:** follow *CA key lost* (re-root).

> **Give the anchor a DNS name.** The one thing that makes the restore seamless is
> the replacement being reachable **where the fleet expects it.** Set the anchor's
> endpoint to a hostname at setup (`gw create --endpoint anchor.example.com:51900`
> — `wg` accepts and re-resolves hostnames), so an anchor move / hardware swap is
> just updating one DNS record. If instead the replacement lands on a **new IP**:
> reachable nodes self-heal (the anchor dials them, WireGuard roaming fixes
> the path), but **outbound-only nodes** (those advertising no endpoint) only knew the old address
> and can't learn the new one on their own — re-join those few by hand. A stable
> DNS name avoids the whole problem.

Either way the data plane keeps running until credentials expire — the anchor is not
in the data path.

## SOP: fleet-wide teardown ("everything disconnected at once")

Usually one of:

1. **Clock skew.** Symptoms: `gw diagnose` shows mass `credential EXPIRED` or
   renew "timestamp skew too large". Fix NTP/chrony on the affected hosts; trust
   recovers as records re-verify.
2. **Anchor unreachable past one credential TTL.** Credentials lapse fleet-wide.
   Restore the anchor (above); nodes recover on the next renewal.
3. **Botched re-root.** The old CA was dropped from `trusted_pubs` before every
   node had a new-CA credential. Re-add the old key fleet-wide to restore the
   overlap, let all nodes renew under the new CA, *then* drop the old key.

`gw diagnose` on a couple of nodes will tell you which of these it is.

## SOP: post-quantum PSKs (`gw pq`)

WireGuard's handshake is X25519; a future quantum computer breaks it, and
recorded traffic breaks retroactively (harvest-now-decrypt-later). WireGuard's
designed-in mitigation is the optional preshared key, mixed symmetrically into
the handshake — greasewood derives one per link from a mesh **pq secret**
(epoch-numbered, `pq_secrets.json` in the data dir, 0600 root):

```
sudo gw pq rotate          # on any node: mint the first (or next) epoch
sudo gw pq install gwpq1…  # on every other machine, with the printed share
```

That's the whole rollout. No restarts anywhere: the daemon re-reads the secret
file every reconcile cycle, advertises the epochs it holds in its record
(unsigned display-style field, like `version`), and each pair enables its PSK
the moment **both** ends advertise a common epoch — the key is *derived*
(HKDF over the epoch secret and the two tunnel pubkeys), never negotiated, so
both ends compute the identical value independently. `gw watch` grows a `pq`
column showing the epoch each link runs on (empty = classical); `gw pq` shows
fleet readiness. New joiners need nothing: the anchor hands every held epoch
over the door tunnel, whose own PSK comes from the out-of-band join token —
that channel is already quantum-safe.

Moving the share: it is a secret — use a channel you trust. OpenSSH ≥ 9.0
(2022) uses hybrid post-quantum key exchange by default, so an ssh session
between current machines qualifies.

**Rotation** is the same two commands again: `rotate` mints epoch N+1, install
it everywhere, and each pair re-keys to the new epoch as it spreads (a pair
always uses its highest common epoch, so mixed states keep working). Retire an
old epoch afterwards by deleting its entry from `pq_secrets.json` on each node
— a node holding none converges its links back to classical, visibly in the
`pq` column.

Expect at most a brief blip per link when a PSK flips on or rotates: both ends
flip within a gossip-plus-reconcile cycle of each other, and an established
session keeps flowing until its next rekey either way.

**Per-pair ML-KEM (automatic).** On runtimes whose `cryptography` ships
ML-KEM-768 (≥ 48), each pair upgrades itself from the group-epoch key to a
**per-pair** encapsulated key with zero operator action: every daemon mints an
ML-KEM keypair, advertises the public key in its record, the lower-id end of
each pair gossips one ciphertext, and the pair switches only after both ends
publish matching readiness marks (proof they derived the identical key). The
per-pair key *mixes the epoch secret in*, so it is strictly stronger — it
removes the group secret's one caveat (a compromised member could decrypt
other pairs' recorded traffic; see security.md). In `gw watch`, a `k` prefix
in the `pq` column marks a pair on its per-pair key (`k2` = ML-KEM mixed with
epoch 2); `gw pq` details per-node support. Pairs where either end lacks
ML-KEM simply stay on the epoch tier — mixed fleets need no planning. The
node's KEM state lives in `pq_kem.json` beside its other keys; deleting it
mints fresh keys and the affected pairs re-converge by themselves.

## SOP: rotate a node's tunnel key (`wg_priv`)

Low urgency (the key is self-limiting). Regenerate `wg.key` and restart the
daemon; renewal carries the new `wg_pub` to the anchor, and peers pick it up on
their next reconcile. No CA action needed — the address is anchored to `id_pub`,
not `wg_pub`, so it doesn't change.

## SOP: TLS service certs (`gw cert-request`) + auto-renewal

`gw cert-request` gets an x509 leaf cert from the anchor for a local service (e.g.
Postgres). The leaf key is generated locally and never leaves the node; the cert
is short-lived (`[anchor] tls_cert_ttl`, default 7d). The node needs the `tls`
capability (grant it with `gw set-caps` on the anchor).

Request once, with a reload hook so the service picks up rotations:

```
sudo gw cert-request --san db.myfleet.internal \
     --reload-cmd "systemctl reload postgresql"
# writes <data_dir>/tls/db.key, db.crt, ca.crt; point the service at them
```

The three files need not share a directory — override any of them with
`--key-out` / `--cert-out` / `--ca-out` (e.g. key under `/etc/ssl/private`, CA in
the system trust store).

**Three files, don't conflate them:**
- the **key/cert/ca** go wherever you point them (the `--*-out` flags, else
  `<data_dir>/tls/`);
- **`greasewood.toml`** is the daemon config — `cert-request` only *reads* it (for
  `data_dir` + the default SAN), never writes it; it lives wherever you pass
  `gw -c …`;
- **`<data_dir>/tls/managed.json`** is the **renewal source of truth** — it
  records each managed cert's three paths, and the daemon reads it to know where
  to re-issue. Its location follows `data_dir` (no separate flag). `cert-request`
  prints both the config and the manifest path so you know where the renewal
  record lives.

**Auto-renewal is automatic and lives in the daemon** — no cron, no extra unit.
The daemon re-issues each managed cert at ~half its TTL into its recorded paths,
then runs `--reload-cmd`. So the one systemd service that keeps the mesh
credential fresh keeps service certs fresh too.

- **Check state:** `gw cert-status` (shows each local cert + expiry). Renewals log
  to `journalctl -u greasewood` as `auto-renewed TLS cert` / `cert reload_cmd ran`.
- **Change SANs, paths, or the reload command:** just re-run `gw cert-request`
  with the new flags — the manifest entry is keyed by `--name`, so it's replaced
  in place. Changing the paths **relocates** it: the daemon renews into the new
  locations and `cert-request` flags the old files as orphaned (remove them once
  nothing reads them — greasewood won't delete key material for you).
- **One-shot (no auto-renewal):** `gw cert-request --no-auto-renew`, then renew by
  hand before expiry.

Troubleshooting:
- **Cert not renewing** (expiry creeping up in `gw cert-status`): the daemon must
  be running and the anchor reachable over the overlay, and the node must still hold
  the `tls` cap. Check `journalctl -u greasewood` for `TLS cert auto-renewal
  for … failed`; run `gw diagnose` to confirm the link to the anchor; confirm the cap
  with `gw watch` on the anchor. A renewal failure is retried on the next cycle.
- **Cert renewed but the service still serves the old one:** the reload hook
  didn't take. The new files *are* on disk — check `journalctl` for `cert
  reload_cmd … exited`, and test the command by hand (e.g. `systemctl reload
  postgresql`). The reload runs only after a successful renewal and is non-fatal,
  so a bad hook never blocks renewal; fix it and it runs next cycle (or reload
  the service manually now).
