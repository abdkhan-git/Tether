# Localhost bridge (F3): share a port with your other devices — design

`localhost:3000` on the desktop opens on the laptop, without exposing it to the network. The desktop's user shares a port; the laptop starts listening on its own `localhost` and carries each connection over the paired, encrypted QUIC link to the desktop's loopback. This note fixes the design before code; its threat model (end of this note) moves into SECURITY.md when the feature ships. The bridge is the **second capability** (`ports.connect`) on the grant machinery Compute built: a `Grant` is about its signer, so only the desktop can let anyone reach the desktop's ports.

**Home (no new tab):** the **Devices** page. This device's card gets **Shared ports**: "Share a port…", each share with its label, the devices it is shared with, live connection count, and Stop. Every other device's card shows **Ports shared with this PC**: "3000 · Vite → localhost:3000", with Open in browser, Copy address, and a switch to stop listening for it here.

## Decided with the owner (2026-11-30)

- **Home:** Devices, as above.
- **Who:** chosen per share. The share sheet lists the other devices, all ticked by default. One grant per device, so a device paired later gets nothing until it is added.
- **The other side listens automatically** once a share reaches it and both devices are online. A switch on the sharing device's card (on the device that listens) turns it off there.
- **Lifetime:** until stopped. A share survives restarts. It **pauses by itself** if a different program takes the port (see "The program behind the port").

Decided here (technical; said so to the owner): TCP only (no UDP in the first version); no remote asks in the first version (the laptop cannot ask the desktop to share a port: the desktop's user shares, so a compromised laptop cannot prompt-spam the desktop or learn what listens there); the bridge gets its own QUIC connection (below); ports below 1024 cannot be shared; ports that give control of the machine need a second confirmation.

## What has to be true

1. **Nothing is reachable unless the affected device shared it.** A peer can reach a port only if that port's device signed a grant for that peer and that port, and the grant is in force at the moment the connection opens. A compromised device cannot create or forge such a grant.
2. **Only loopback, only the shared port.** The sharing device dials `127.0.0.1` or `[::1]` at the shared port number, nothing else. A peer never supplies an address, so the bridge cannot be turned into a way into the desktop's LAN.
3. **Not exposed on the other side either.** The listening device binds loopback only, never a LAN address, and accepts only connections from programs run by its own OS user. A web page in its browser cannot reach the shared service through DNS rebinding.
4. **The right program.** A share is bound to the program that listens on the port. If another program takes the port, connections are refused until the user shares again.
5. **Withdrawal is immediate.** Stopping a share, unticking a device, or revoking a device closes that device's bridged connections within a second, and refuses new ones.
6. **The clipboard never waits.** A bridged connection that stalls (a slow service, a paused download) cannot delay sync, notes, Pulse beats or Flow input, and cannot exhaust the peer connection's limits.

## The model: grants in the log, connections outside it

```
Capability::PortsConnect(u16)                      // joins TasksRun(TaskKind)
OpKind::Grant     { to, cap: PortsConnect(port), allowed }   // existing op: about its author only
OpKind::PortLabel { port: u16, label: String }     // cosmetic name, latest per (author, port); ≤ 64 bytes
```

- **A share is a set of grants.** Device D shares port 3000 with L by signing `Grant { to: L, cap: PortsConnect(3000), allowed: true }`. Stopping it signs `allowed: false` for each device. `OpLog::grants()` already takes the latest per `(author, to, capability)` and drops grants from or to inactive members, so this needs no new merge rule. The shares D offers L are a function of the log: `bridge::shares_for(log, on: D, to: L)`.
- **Why grants go in the log** (not a direct message): they are signed, agreed on by every device, survive restarts (the owner's "until I stop it"), and show up on every Devices card. The laptop learns what to listen on from the log alone.
- **The decision is a pure function in `tether-core`:** `bridge::may_open(log, me, peer, port) -> Result<(), Refuse>`: the peer is an active member, `me` has a grant in force to it for `port`, and the port is shareable. The daemon calls it on every new bridged connection, and the simulator checks it against an oracle.
- **Connections are not in the log.** They are QUIC streams, too short-lived and too many to record. Nothing about their content is logged; the daemon logs only `port`, the peer, and the byte counts at close (debug level).
- `PortLabel` carries a label the user typed ("Vite") and nothing that matters for security. It is bounded and shown escaped like any device name.

## The bridge connection

A second QUIC connection to the peer, used only for bridged streams, opened on first use and closed after 60 s with none:

- **Why separate:** QUIC flow control is per connection. The main connection allows 64 streams with about 4 MiB each and 16 MiB in all, sized for sync messages and Drop chunks. A bridged connection whose reader stalls keeps its stream window full; four of them would fill the main connection's window, and the clipboard would wait. A connection of its own has its own windows and stream limit, so a stall in the bridge cannot touch sync. Datagrams (Pulse, Flow later) stay on the main connection.
- **Same authentication:** the same endpoint, mutual TLS with pinned device keys, and the same trust gate, with ALPN `tether-bridge/1`. The server checks the ALPN and the peer's trust before accepting any stream; a bridge connection carries no sync messages, and the main connection accepts no bridge streams.
- **Its limits:** 128 concurrent streams, a 256 KiB window per stream, 8 MiB for the connection, at most 32 new streams a second per peer (past that the connection is closed, as on the main one). 256 KiB per stream still fills a 1 ms LAN at about 250 MB/s and a 5 ms Wi-Fi link at about 50 MB/s.
- **One stream per TCP connection.** The opener writes a 4-byte header `[1 (version), kind, port_hi, port_lo]`, then the bytes. The answer starts with one byte: `OPEN`, or a refusal code (`NotShared`, `ProgramChanged`, `NoListener`, `Busy`), and then the bytes. Header and answer have a 5 s timeout. After that the stream is a pipe: copied both ways with 64 KiB buffers, so **backpressure is QUIC's flow control**: the daemon reads from TCP only as fast as the stream accepts, and from the stream only as fast as TCP accepts.
- **Closing maps one to one:** a TCP FIN finishes the stream's send side (half-close works, so request-then-shutdown protocols work); a TCP reset, or an error, resets the stream, and a reset stream resets the TCP connection. When the QUIC connection dies (15 s idle timeout, a revoke, the peer going away) every bridged TCP connection is reset. TCP state cannot move to a new link, so the laptop's browser reconnects as it would after a dev server restart. Wi-Fi changes are covered by QUIC's connection migration.
- **Priority:** bridged streams are below sync on the main connection (they are not on it at all) and compete fairly with Drop's chunks for bandwidth through the two congestion controllers. Measured, not assumed (see "Measurements").

## On the sharing device (the desktop)

1. **Share** (Devices, this device's card, "Share a port…"; `tether ports share 3000 --name vite --to laptop`): port 1024 to 65535; the devices (all ticked); an optional label. (No rule for the daemon's own port: QUIC is UDP, the bridge shares TCP, so the same number is a different socket.) Needs a second "Yes, share it": ports that give control of the machine (3389 RDP, 5900 to 5903 VNC, 5985 and 5986 WinRM, 2375 and 2376 Docker, 9222 and 9229 browser and Node debuggers, 5037 adb), with the reason shown ("Anyone with this port can run programs on this PC"). The daemon signs one `Grant` per ticked device and a `PortLabel`.
2. **A connection arrives:** `may_open`, then the connection limits, then dial `127.0.0.1:port` and, if refused, `[::1]:port` (Node 17+ and some dev servers listen on `::1` only) with a 3 s timeout. Never any other address.
3. **Check the program** on the other end of the new TCP connection (below). If it is not the share's program, close it and answer `ProgramChanged`.
4. **Pipe** until either side closes.
5. **Watch the grants:** when the log changes, every open bridged connection is checked against `may_open` again; one no longer allowed is reset at once.

### The program behind the port

When a share is made, the daemon records which program listens on the port (its full path), in the sealed store, not in the log. If nothing listens yet (sharing before starting the dev server is normal), the first program seen is recorded and shown on the card ("3000 · node.exe").

For each bridged connection the daemon asks the OS who owns **the other end of that exact TCP connection** (`tether_os::net::loopback_peer(local, remote)`), after connecting. Checking the connection itself, not the listener before connecting, leaves no gap for another program to slip in between the check and the use. A different program pauses the share: connections are refused with `ProgramChanged`, and this device's user gets a notification ("Port 3000 is now used by python.exe, not node.exe. Sharing paused.") with **Share again**, which records the new program. A failed lookup refuses the connection (fail closed).

`node.exe` serves many projects, so the binding stops a different program, not a different project on the same runtime. Said plainly on the card's help text.

## On the listening device (the laptop)

1. **Listen automatically** for each port the log says is shared with this device, while the sharing device is connected and this device's switch for that share is on. Bound to `127.0.0.1` and `[::1]` only, with `SO_EXCLUSIVEADDRUSE` on Windows (no other program can bind the same port over it) and without `SO_REUSEADDR` elsewhere. The listener closes when the share stops, the device goes down (Pulse), or the switch is turned off.
2. **The port number** is the shared one if nothing listens on it here, on any address (`port_listened`; see milestone 2 for why a successful bind is not enough), otherwise one the OS picks, shown on the card ("3000 → localhost:52114"). The page never chooses a number. A different number changes the browser origin (cookies and storage are per port); the card says so when it happens.
3. **Only this user's programs:** for each accepted connection, `loopback_peer` finds the program on the other end; its OS user must be the daemon's user, or the connection is closed. A second account on the laptop cannot reach the desktop's service. A failed lookup closes it.
4. **The rebinding check:** a browser page can make the laptop's browser connect to `localhost:3000` under its own name (DNS rebinding). Each such request carries `Host: evil.example`. The daemon reads the first bytes of each connection (at most 8 KiB, at most 5 s). If they start with an HTTP/1.x method, the `Host` header must be `localhost`, a name ending in `.localhost`, `127.0.0.1` or `[::1]`, any port; otherwise the connection gets `421 Misdirected Request` and closes. Anything not starting with an HTTP method (TLS, a database protocol) passes unchecked: a browser cannot send it. The peeked bytes are forwarded unchanged.
5. **Then open the stream** to the sharing device, send the header, wait for `OPEN`, and pipe.

**Open in browser** is its own command that takes a share's id and builds `http://localhost:<local port>/` in Rust. It goes through the same opener as `open_link`, and the page never supplies a URL.

## Platforms

`tether_os::net::loopback_peer` is the one piece that needs the OS:

- **Windows (built and verified first):** `GetExtendedTcpTable` (v4 and v6, owner PID) finds the process holding the other end; `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION`, `QueryFullProcessImageNameW` for its path, and its token's user SID compared with the daemon's.
- **Linux:** `/proc/net/tcp` and `tcp6` give the socket's uid and inode; the PID and `/proc/<pid>/exe` come from a scan of `/proc/*/fd`.
- **macOS:** `proc_listpids` and `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` for the socket, `proc_pidpath` for the path.

The Linux and macOS versions are compiled in CI and stay unverified until run on a real machine, as with the clipboard. **Fail closed:** where `loopback_peer` is not available or fails its startup self-test (it must find the daemon's own test connection), ports can be neither shared nor listened for, and the card says why.

## Limits

| | |
| --- | --- |
| Shares | 32 ports per device; one label (64 bytes) per port |
| Listening | 32 forwarded ports per device |
| Bridged connections | 128 per peer at once (the bridge connection's stream limit); 32 new per second per peer |
| Windows | 256 KiB per stream, 8 MiB per bridge connection; 64 KiB copy buffers each way |
| Timeouts | header and answer 5 s; dial 3 s; HTTP peek 5 s and 8 KiB; bridge connection closed after 60 s unused; no idle limit on a bridged connection itself (dev servers hold WebSockets open) |
| Withdrawal | open connections re-checked on every log change; closed within 1 s |

## Simulator invariants

A bridge model in `tether-sim`. Devices share and stop sharing ports with chosen devices, label them, and are revoked. Devices try to open connections to every port of every device at random moments. The adversary signs grants as itself that try to name another device's ports (impossible by construction, and checked), opens to ports nobody shared, and keeps opening after it is unticked or revoked.

- A connection to device D's port P from device L is accepted only if, at that moment and in D's own log, L is an active member and D's latest grant to L for `PortsConnect(P)` is `allowed` (oracle: the shares each device actually made, in order).
- After D withdraws a grant, or L is revoked, and D has applied that operation, D accepts no connection from L to P, and every one already open is closed in the same step.
- Every honest device computes the same shares for every pair of devices, equal to the oracle, whatever order the operations arrived in.
- Mutation checks to prove the invariants bite: any device's grant counting, the oldest grant winning, a revoked requester still accepted, open connections surviving a withdrawal.

### As built (milestone 1, 2026-11-30)

- `tether_core::bridge`: `Shares::from_log(log)` resolves every share once (from `OpLog::grants()` and `OpLog::port_labels()`); `may_open(on, from, port)` refuses `NotShareable`, `NotMember` (also a device asking itself) or `NotShared`; `shared_by(on)`; `shared_with(to)` keeps at most 32 ports per sharing device, the lowest. `Shares` is equal on every device that holds the same operations, so the daemon can keep one and rebuild it when the log changes. `clean_label`, `shareable`, `control_port`.
- `Capability::PortsConnect(u16)` (appended, so existing grants decode unchanged) and `OpKind::PortLabel`. A port grant below 1024, or a label that is long or not already clean, is out of limits: refused by `append_local` and dropped on receipt.
- **Found by the simulator: "re-check when the log changes" must not mean "when the number of operations changes".** The model first re-checked a device's open connections when its operation count moved. Seed 188 failed: a revocation added one operation and pruned exactly one of the revoked device's, so the count stayed the same, the re-check was skipped, and a revoked device kept its connection. The daemon must re-check on every applied batch that changed the version vector *or* membership (it already reports `membership_changed`), never on a count.

### As built (milestone 2, `tether_os::net`, 2026-11-30)

- `loopback_peer(local, remote) -> Peer { pid, exe, same_user }`; `same_file`; `self_test()` (a connection inside this process must be found as this process, its program and its user; the bridge stays off if not); `port_listened(port)`; `bind_loopback(port, v6)`; `supported()` (Windows and Linux; false on macOS).
- **Windows:** `GetExtendedTcpTable` (connections or listeners, v4 and v6, bounded reads of each row), `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `QueryFullProcessImageNameW`, the token's user SID. The table is read again *while the process is held open*, so a process that ended and whose id was reused cannot be mistaken for the one that held the connection. A process this user cannot open (another user's, or an elevated one) is reported as not this user, with no path: an elevated dev server on the sharing device is therefore refused (it cannot be matched to a recorded program).
- **Linux:** `/proc/net/tcp` and `tcp6` (the parser is plain code, unit-tested on every platform), the socket's uid from the table itself, its process from `/proc/*/fd`, its program from `/proc/<pid>/exe`. Compiled and clippy-clean; not yet run (CI runs its tests).
- **macOS: not built.** `tether-os` does not build for macOS today (the `clipboard/macos.rs` break), so its `libproc` code could not even be compiled from here. `supported()` is false and the bridge refuses there, as the sandbox does.
- **Measured on Windows 11, which changed the listener design:**
  - Binding a listener's exact address is refused whether or not it holds `SO_EXCLUSIVEADDRUSE` (`WSAEADDRINUSE`, or `WSAEACCES` with `SO_REUSEADDR`). The exclusive flag is kept as the documented defence, but no control shows it making a difference here.
  - A socket may be bound to `0.0.0.0:port` over our `127.0.0.1:port`, even an exclusive one, and listen; loopback connections still reach ours, the more specific listener (tested).
  - **The reverse is the real risk:** Windows lets `127.0.0.1:port` be bound over another program's `0.0.0.0:port` or `[::]:port` listener, which then silently loses its loopback connections to us. So `bind_loopback` now refuses a port that any socket listens on, on any address of either family (`AddrInUse`), and the listening side falls back to a port the OS picks. A program that starts listening between the check and the bind gets only non-loopback connections, never ours.

### As built (milestone 3, the daemon, 2026-12-04)

- `tetherd`'s `bridge.rs`: the sharing side (`serve_connection`, `serve_stream`: header, `may_open`, loopback dial, the program check, then the pipe), the listening side (`bridge_loop` reconciles listeners from `Shares::shared_with`; `serve_local`: same-user check, a stream on the bridge connection, then the pipe with the `Host` check), and `ports_changed` (resolve shares again; reset every open bridged connection no longer allowed; close bridge connections to devices no longer trusted). Its own lock, never nested with the state lock. Settings (bound programs, paused shares, switches turned off) are sealed in the store (`meta 'bridge'`).
- **When shares are resolved again:** after any applied batch with a `Grant` or `PortLabel`, and on every membership change, which all go through `refresh_gate`, including local pairing, joining and revoking. The trigger is what arrived, never a count of operations (milestone 1's finding).
- **The bridge connection:** ALPN `tether-bridge/1` on the same endpoint and the same mutual TLS; the server advertises both ALPNs and routes by the one agreed. The dialling side's limits are its own (128 streams, 1 MiB per stream, 16 MiB in all); the accepting side raises its stream limit to 128 after the handshake, but its per-stream window stays the endpoint's (about 4 MiB), because quinn sets that per endpoint. Either way a stall fills only the bridge connection's windows, never sync's.
- **The pipe:** 64 KiB buffers each way, QUIC flow control as backpressure; FIN to finish and finish to shutdown (half-close works); an error, a reset or a withdrawal resets both sides, the TCP side with an abortive close (`set_zero_linger`, an RST). With the `Host` check, the program's bytes are held until `check_host` passes them; the stream is opened first, so protocols whose server speaks first still work.
- Control protocol v14: `Ports`, `PortShare { port, label, to, confirm }`, `PortStop`, `PortListen`, `PortReshare`; reply `Ports`; event `PortsChanged` (not sent for each connection opening or closing; the counts are read when the page fetches). CLI: `tether ports [list|share PORT [--name] [--to ID]... [--yes]|stop|listen ID PORT|ignore ID PORT|reshare PORT]`; without `--to`, every other active device.
- **Debug builds only:** `TETHER_TEST_FORCE_LISTEN=<device>:<port>` makes a daemon listen for a port whatever the log says, and keep those connections open on withdrawal, as a compromised device would. Tests use it to prove the sharing side refuses and resets by itself. Release builds have no such switch.
- **Found while building it:**
  - **A client that half-closes at once was dropped.** The lookup accepted only ESTABLISHED; a program that sends its request and shuts its sending side is already in FIN_WAIT when it is looked up. It now accepts every state in which the connection still has an owner (established through closing; never TIME_WAIT or listening). Regression test in `tether-os`.
  - **After pairing, the inviter refused the new device as "not a member"** until the next grant arrived, because a local membership change never passed through `apply`. Shares are now resolved again in `refresh_gate`.
  - **One mutation survived at first:** removing the sharing side's reset on withdrawal, because the honest listening side resets too. A test where the listening side plays a compromised device now catches it.

## Tests for the rest (daemon, `tether-os`)

- **Byte for byte:** random sizes from 0 to 64 MiB through the bridge to an echo server, both directions at once; half-close (the client shuts its sending side and still reads the whole reply); a reset on either end resets the other; 128 connections at once, the 129th waits for a slot.
- **Refusals:** a port not shared; shared with another device but not this one; after Stop; after unticking; after revoking the device (open connections closed within a second, new ones refused); a port shared before anything listened records the first program; a different program on the port is refused as `ProgramChanged` (a second test server binary).
- **Loopback only:** the listener is not reachable on any LAN address of the machine; the sharing device never dials anything but loopback (the dialer takes a port number, not an address, by type).
- **Rebinding:** `Host: evil.example` gets 421; `localhost:3000`, `app.localhost`, `127.0.0.1` and `[::1]` pass; TLS bytes pass unchecked; a 9 KiB header or a 6 s silence is closed.
- **Other users:** `loopback_peer` unit tests (finds the daemon's own connection, its path, its user); the other-user refusal with an injected lookup, since no test runs as a second account (as for the control channel).
- **The clipboard does not wait:** with 32 bridged connections stalled (their readers paused, windows full) and one bulk transfer running, clipboard sync between the two daemons stays within its normal p99. The same test with the bridge on the main connection must fail, so the test proves the separation matters.

## Measurements

On one machine (two profiles, loopback), stated as such: throughput of one bridged connection and of 8 at once; added latency per request (an HTTP GET through the bridge minus the same GET direct), p50 and p99. Between the two machines with the laptop (waits for it): the same, over Wi-Fi and wired. Nothing goes into the README until measured with hardware and method stated.

## Build order

1. **Core:** `Capability::PortsConnect`, `PortLabel` with its decode limit, `bridge::shares_for` and `bridge::may_open`, the shareable-port rules; the simulator bridge model and its invariants, with mutation checks.
2. **`tether-os::net`:** `loopback_peer` on Windows, verified; Linux and macOS compiled and clippy-clean for their targets; the exclusive loopback bind.
3. **Daemon:** the bridge connection (ALPN, limits), the sharing side (dial, program binding, re-check on log changes), the listening side (listeners from the log, user check, rebinding check), control protocol v14 (`Ports`, `PortShare`, `PortStop`, `PortListen`, event `PortsChanged`), CLI `tether ports`. The tests above, end to end with two daemons.
4. **App:** the Devices card sections, the share sheet (with the second confirmation for control ports), Open in browser and Copy address, the "sharing paused" notification with Share again. Share, stop and listen commands go to the main window only; the palette, scratchpad and floating shelf are refused by Tauri's ACL (checked in the release app).
5. **Measure** on one machine; the laptop run when it is at hand.

Two profiles on one machine cover everything except the measurements between machines. On one machine the listening side's port falls back to an OS-chosen one, because the shared port is taken by the service itself, which tests that path for free.

## Out of scope for the first version

UDP; sharing a port of another machine on the desktop's LAN (only loopback, by design); remote asks ("laptop asks the desktop to share 3000"); listing the desktop's open ports to peers; HTTPS termination or rewriting; sharing with people outside your own devices (Spaces, P8); listening on anything but loopback.

## Threat model

```
Feature: localhost bridge. A device shares a TCP port on its loopback with chosen devices
  (signed Grant { PortsConnect(port) } per device, PortLabel); those devices listen on their
  own loopback and carry each connection over a separate, mutually authenticated QUIC
  connection (ALPN tether-bridge/1) to the sharing device, which dials only its own loopback
  at the shared port. tether-core bridge.rs (shares_for, may_open), tether-os net.rs
  (loopback_peer), tether-daemon bridge.rs, the Devices page. Design: docs/bridge-design.md.
Capability it needs: ports.connect, per port and per device, off by default. Sharing is a
  local action on the sharing device (its main window or its CLI); a Grant applies only to
  its signer, so no other device can share anything on it. Stoppable per port and per
  device from that device's card or `tether ports stop`.
What an attacker gains if it is abused: whatever the shared service gives to localhost
  (dev servers often trust localhost fully; a debugger port means running code); a way
  into other services on the desktop or its LAN; a desktop service exposed to the laptop's
  network, to other accounts on the laptop, or to web pages the laptop's browser visits;
  sync stalled by bridged traffic.
Who could abuse it: a compromised member (connects to what it was given, tries ports it
  was not, floods connections, forges grants); a web page on the listening device (DNS
  rebinding to localhost); another OS user or a process of another user on the listening
  device; a different program that takes the shared port on the sharing device; someone
  on the network (gets nothing: rule 1, and listeners are loopback only).
Mitigations:
  - Nothing shared by default; a grant per port and per device, signed by the device that
    is affected (cannot be forged); grants from or to a revoked device count for nothing;
    may_open checked on every connection and again on every log change (open ones closed).
  - Loopback only on both sides: the dialer takes a port, never an address (by type); the
    listener binds 127.0.0.1 and [::1] with an exclusive bind.
  - Only the listening device's own user: the program on the other end of each accepted
    connection must run as the daemon's user (loopback_peer); fail closed.
  - DNS rebinding: an HTTP/1.x request whose Host is not localhost, *.localhost,
    127.0.0.1 or [::1] gets 421 and is closed.
  - The program behind the port: recorded at share time; each connection's other end
    checked after connecting (no gap); a different program pauses the share until the
    user shares again.
  - Ports below 1024 refused; control ports (RDP, VNC, WinRM, Docker, debuggers, adb) need
    a second confirmation with the reason shown.
  - The bridge has its own QUIC connection, so its flow control cannot stall sync; bounded
    streams, windows and rates; no content logged.
  - Main-window-only commands in the app; every port, id and device checked in Rust; Open
    in browser builds the URL in Rust.
Limits: see "Limits" above.
Test or invariant proving the main property: simulator bridge model (a connection accepted
  only under the sharing device's own grant in force; closed after withdrawal or
  revocation; shares agree with an oracle; mutation checks); daemon end-to-end tests
  (refusals, withdrawal within a second, ProgramChanged, loopback-only, rebinding, the
  clipboard-does-not-wait test with a control); tether-os loopback_peer tests.
Residual risk the user should know about: a shared service is as reachable from the other
  device as from this one, with all the trust it gives localhost; a compromised device
  you shared with can use it fully until you stop the share or revoke the device; the
  program check names a program, not a project (any node.exe passes for a node.exe share);
  on the listening device any program of the same user, including malware already running
  as that user, can use the forwarded port; non-HTTP protocols are not checked against
  rebinding (browsers cannot speak them); macOS and Linux cannot share or listen until
  loopback_peer is verified there.
```
