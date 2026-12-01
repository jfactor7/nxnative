# Plan: local wireless, LAN and Nextendo online

Status (2026-12-01): phases 1–4 done; 6 done for Mario Kart 8 Deluxe (a Wireless Play race between two copies), Mario Party Superstars open; 7 and 8 in progress. Branch `test/networking`, pushed only to the fork (`origin`), rebased on upstream's main. Each phase ends at a working state that is tested before it is committed; nothing is committed untested.

## Goals and rules

- **General, not per game.** All of it lives in the host (`nn::ldn`, `nn::socket`, `nn::nifm`, `nn::ssl`, account, friends) and follows Horizon's semantics, so every game that imports those functions gets it. No profile keys, build-ID gates or per-game branches unless a phase proves one unavoidable. Installed games that import `nn::ldn` today: Mario Party Superstars, Mario Tennis Fever, Animal Crossing, Mario Kart 8 Deluxe, Mario & Luigi Brothership, Rhythm Heaven Groove, Donkey Kong Bananza, Super Mario Galaxy, TUNIC, Metroid Prime Remastered (several only through the SDK; which ones really use it is found in phase 6).
- **First test game: Animal Crossing (`01006F8002326000`, 3.0.3).** Its `main` holds Pia and NEX (`pia::session`, `nex::NexMatch*`) and imports 25 `nn::ldn` functions (Initialize, Open/CloseAccessPoint, CreateNetwork(Private), SetAdvertiseData, SetStationAcceptPolicy, Reject, Open/CloseStation, Scan(Private), Connect(Private), Disconnect, DestroyNetwork, GetState, GetNetworkInfo, GetNetworkConfig, GetSecurityParameter, GetIpv4Address, MakeBroadcastAddress, GetDisconnectReason, AttachStateChangeEvent, Finalize), `nifm::SetLocalNetworkMode` / `SubmitNetworkRequestAndWait` / `GetCurrentIpConfigInfo`, and UDP and TCP socket calls (SendTo/RecvFrom, Listen/Accept/Connect, Poll, GetAddrInfo).
- **Off by default.** The host stays offline and deterministic unless networking is switched on (`DM_NET=off|local|lan|online`, a launcher setting later). With it on, the deterministic clock is off.
- Per AGENTS.md: root causes, not workarounds; findings in `docs/reference/services.md` plus the symptom index and the game notes' "Found on this game"; `regress.py check --games` on the five games a change most likely reaches before each commit that touches shared code.

## Architecture

The socket layer in `dm/host/hle_net.c` is already a small in-process network stack (its own descriptors, packet queues, poll and select). It grows into three address classes, decided per packet:

| Destination | Goes to | Mode |
|---|---|---|
| `127.0.0.0/8` | the existing in-process queues, unchanged | always |
| the local-wireless subnet (`169.254.x.0/24`, as Horizon's ldn hands out) | the **overlay**: UDP frames `{src vip:port, dst vip:port, payload}` sent over one host UDP socket to the peer's real endpoint; the subnet broadcast fans out to every node | `local` and up |
| anything else | real Darwin sockets (UDP and TCP), fed into the same queues by a host reader thread so poll/select stay uniform | `lan` (private ranges) and `online` (allowlisted names) |

Local wireless uses virtual IPs rather than the Macs' real addresses (Ryujinx's RyuLDN does the same; `ldn_mitm` uses real ones). Two copies on one Mac then work, because each node's game ports live in its own virtual address. The same overlay can later run over a relay for internet play.

**`nn::ldn` back end** (new `dm/host/hle_ldn.c`, replacing the stubs in `hle_offline.c`):
- State machine as on Horizon: None → Initialized → AccessPoint → AccessPointCreated, or → Station → StationConnected. The state-change event fires on each change, on disconnects and on node-table updates.
- `NetworkInfo` (0x480 bytes) built from the config, the user config (name), the advertise data (≤ 0x180), the security mode and passphrase, and the node table (≤ 8 nodes: virtual IP, MAC, name, local communication version).
- Scan filters by local communication ID, scene ID, SSID and network type, as Horizon does. Accept policy, Reject and disconnect reasons.
- **Discovery and control** on a host UDP port (configurable, `DM_LDN_PORT`): Scan broadcasts a query to the LAN (and to a peer list, `DM_LDN_PEERS`, for same-Mac tests and networks that block broadcast); an access point answers with its `NetworkInfo`. Connect opens a TCP control link to the access point, which assigns the node ID and virtual IP and pushes the updated node table to every station.
- Written as an instance struct, not globals, so a unit test can run two nodes in one process.

**`nifm`** (`hle_net.c`): with networking on, `SetLocalNetworkMode(true)` requests succeed without internet (local wireless); in `lan` and `online` the request succeeds when the Mac has a network, and `GetCurrentIpConfigInfo` / `GetCurrentPrimaryIpAddress` report the real interface.

**Accounts** (`account_users.h`, `hle_account.c`): every install keeps the constant default user ID; `DM_UID` overrides it. Decided 2026-12-01, not a per-install random ID: Animal Crossing ties its save to the user ID and asks whether to use the earlier user's save data or start again when the ID changes, so a new ID would put that question to every player with an existing island. Two copies with the same ID visit each other in local play without trouble (tested on one Mac), so local play does not need distinct IDs. Online play (Nextendo) identifies players by account; revisit there.

## Phases

Each phase lists its test; the commit comes only after the test passes.

0. **Baseline.** `git fetch` + rebase on `origin/main` (no build running), branch `test/networking`, build the host, run the host tests and Animal Crossing once offline. No commit.
1. **User ID.** Done as `DM_UID` (45b4520f); the per-install random ID was dropped (see Accounts). Same-ID local play tested in Animal Crossing.
2. **Socket layer split into address classes**, overlay hook, nothing routed yet. *Test:* `t_net_loopback`, `t_net_eventfd`, a new `t_net_route`; `regress.py check --games` on five socket users (Divinity: Original Sin 2, Star Fox, Animal Crossing, Mario Kart 8 Deluxe, Mario Party Superstars): no change offline. → commit.
3. **`nn::ldn` back end and overlay**, plus `nifm` local mode. *Test:* new `t_ldn` runs an access point and a station in one process: scan finds the network, connect fills the node table on both, UDP between virtual IPs and the subnet broadcast arrive, disconnect and reject fire the event with the right reason. → commit.
4. **Animal Crossing on one Mac, two copies** (separate `DM_SAVE`, `DM_NICK`, `DM_LDN_PORT`, `DM_LDN_PEERS=127.0.0.1:<other port>`): copy A opens its gate for local play, copy B flies over, walks around and returns home; save on both. *Test:* that flow, both logs free of new `[RED]` lines, both saves load after. → commit (first milestone). Docs: reference entry, symptom index, Animal Crossing note.
5. **Two Macs on one network.** Broadcast discovery, the macOS firewall prompt, Wi-Fi loss and timeouts. *Test:* the same visit between this Mac and a second Mac, both directions, up to the game's limit of visitors if possible. → commit fixes.
6. **Second and third game, to prove it is general:** Mario Kart 8 Deluxe Local Wireless (a race between two copies), then Mario Party Superstars. Fix in the back end, not per game. *Test:* a full race / a minigame. → commit.
7. **Real sockets for `lan`:** Darwin-backed UDP and TCP with broadcast; `nifm` online. Upstream added this as `DM_NETWORK=lan` (`hle_net_backend.c`, [Network mode](../reference/services.md#network-mode-the-games-sockets-on-the-hosts-own)); the rebase keeps it beside our link: a socket goes to the Mac's own when `DM_NETWORK=lan`, to the link or the in-process queues otherwise. Not limited to private ranges yet. Open: `DM_NET=lan` and `DM_NETWORK=lan` are two switches for one choice, to be made one. *Test:* Mario Kart 8 Deluxe's LAN mode (L+R+left stick at the title) between two Macs. → commit.
8. **`ldn_mitm` compatibility,** so real Switches running `ldn_mitm` and Ryujinx's LdnMitm mode can join: their discovery protocol and real-IP data plane, as a second transport behind the same `nn::ldn` back end (read Ryujinx's MIT source for the format; `ldn_mitm` itself is GPL-2.0, not copied). Done as `DM_LDN_MODE=mitm` on top of `DM_NETWORK=lan` ([the reference entry](../reference/services.md#local-wireless-with-ryujinx-and-switches-running-ldn_mitm)); `t_ldn_mitm` checks it against a station written from the protocol alone. Two Mario Kart copies on one Mac find and join each other's room, then stop at the game's own fixed port (one copy per Mac in this mode). *Test:* an Animal Crossing visit or a Mario Kart 8 Deluxe race with Ryujinx, a modded Switch or a second Mac (not yet: needs a partner on the network). → commit.
9. **Nextendo online (`online`):**
   1. Name resolution (`GetAddrInfo`, `nsd::ResolveEx`) that resolves only Nextendo's names, as mush8 does; every other name fails, so a game can never reach Nintendo.
   2. `nn::ssl` on Network.framework, accepting Nextendo's certificates for Nextendo's addresses only.
   3. Account sign-in with the player's Nextendo account (password only to nextendo.network, token kept in the Keychain), the ID token games check, and `friends` presence.
   4. Read mush8's Nextendo mode to understand the flow (GPL-3.0: understanding only, our own code).
   5. **Gate:** if Nextendo's servers turn away clients that are not theirs, stop and ask Nextendo to register this client. Their key is never taken from their builds.

   *Test:* Animal Crossing's online airport (Dodo Code) with a Nextendo account, then Mario Kart 8 Deluxe online. → commit per working step.
10. **Optional, internet play for local wireless:** the phase 3 overlay over a relay server (our own, or RyuLDN-compatible if Ryujinx allows other clients). → commit.
11. **Front ends:** a Multiplayer setting in the Mac launcher (and iOS later), passing `DM_NET` and the peer list; `Front-ends:` line in that commit.

## Later: iOS

Sending broadcasts needs Apple's multicast entitlement, which an unsigned sideloaded IPA lacks. iPhone discovery would use Bonjour (`NSBonjourServices`), a typed address, or the relay. Local-network permission text (`NSLocalNetworkUsageDescription`) is needed in any case.

## Open questions

- Does Animal Crossing tie a resident to the account ID? (phase 1)
- Does Pia in these games use TCP between local-wireless nodes, or only UDP? (phase 4; the overlay carries UDP first and logs `[RED]` on anything else)
- Which installed games use `nn::ldn` for real, rather than only linking it? (phase 6)
- Does Nextendo's client check cover the games' own NEX login? (phase 9)
