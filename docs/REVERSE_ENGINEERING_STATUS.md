# MW2 reverse-engineering status and validation plan

**Scope:** `feature/standalone-mw2-tool` only. This document records evidence and testable hypotheses; it does not enable Force Host, change game memory, or claim that static analysis proves runtime behavior.

## 1. Target identity and evidence levels

The MW2 target profile currently identifies the Steam multiplayer executable by SHA-256:

`926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492`

A profile match is necessary before interpreting build-specific offsets. It is not sufficient to validate a function's purpose or an ABI. Keep findings classified as:

- **Observed in source:** behavior implemented by the current parser or verifier.
- **Static evidence:** PE metadata, strings, code bytes, xrefs, call edges, or unwind ranges in the exact executable.
- **Runtime-confirmed:** reproduced against the exact executable while the game is running.
- **Capture-confirmed:** observed in a real PCAP/PCAPNG and cross-checked against an independent decoder.
- **Unknown:** not established by the available evidence.

Never promote a static candidate to a runtime-confirmed fact merely because its bytes match.

## 2. MW2 partystate: current parser contract

The current MW2 parser expects the UDP payload marker:

- bytes 0–3: `FF FF FF FF`
- byte 4: `30`
- bytes 5–14: ASCII `partystate`
- byte 15: NUL
- byte 20: packet type
- byte 21: advertised `PlayerCount`

The low nibble selects the packet variant. The implementation accepts the `0x?4`, `0x?8`, and `0x?9` families and explicitly rejects `0x39`.

For the full-header variants (`0x?4` and `0x?8`), the implementation currently reads:

| Offset | Meaning used by the parser |
|---:|---|
| 21 | advertised PlayerCount |
| 46 | validation byte; low nibble must be 4 or 0xC |
| 47 | 64-bit lobby ID |
| 55 | host internal IPv4 |
| 59 | host external IPv4 |
| 63 | host internal port |
| 65 | host external port |
| 130 | beginning of player records |

For continuation (`0x?9`), player records begin at byte 22 and the host/lobby metadata is inherited from the pending first-half state. A pending multipart roster expires after 10 seconds. Repeated records are deduplicated by SteamID, and the parser supports multiple continuation datagrams.

A player record is decoded from a NUL-terminated UTF-8 nickname bounded to 64 bytes. The current implementation calculates the record size from the nickname length and the packet's shortened/full-record cadence. It stops on invalid data, a short tail, or the 18-record per-datagram cap, and records consumed bytes and the stop reason for diagnostics.

**Important count semantics:** do not equate the header's PlayerCount with the number of records in one datagram. Keep three values separate: advertised count, records decoded from the current packet, and unique players in the merged roster. A multipart count match is not equivalent to receiving the explicit complete (`0x?4`) variant.

## 3. Identity, NAT and host resolution

SteamID is the preferred player identity. IP-only identity is unsafe: multiple players can share one public NAT address. The code therefore tracks ambiguous IPs and ambiguous IP:port endpoints separately.

The host header advertises external and internal endpoints. The resolver compares both address and port where available, then rejects ambiguous matches. This is materially stronger than marking every roster member whose public IP equals the host's public IP. Preserve the current regression tests for two players sharing a public NAT IP and for unique internal endpoint resolution.

The UI should distinguish these concepts in wording:

- **Host anunciado no partystate:** the endpoint named by the packet header.
- **Jogador associado ao endpoint do host:** a roster identity uniquely matched to that endpoint.
- **Host eleito inicialmente:** the result of the game's matchmaking/initial election algorithm.
- **Novo host após migração:** the result of the separate host-migration procedure.

Only the first two are currently addressed by the packet parser. They do not prove the third.

## 4. Capture and reassembly invariants

The capture path reads the link-layer type with `pcap_datalink()`; it must not assume every capture begins with a 14-byte Ethernet header. The current code has explicit handling for Ethernet (including common VLAN tags), raw IPv4, and loopback/null link types, and parses IPv4 using IHL and Total Length.

IPv4 fragments are keyed by source, destination, identification, and protocol. Reassembly is bounded by cache count and expiry; malformed lengths, truncated fragments, and overlapping fragments must be rejected rather than guessed. Keep all limits explicit and test expiry, out-of-order arrival, duplicate fragments, overlap, missing final fragment, and ID reuse.

Npcap's own API documentation warns that saved/live captures may use different link-layer formats and directs callers to inspect `pcap_datalink()`: https://npcap.com/guide/wpcap/pcap.html

## 5. Host election and migration: separate research tracks

### MW2 Steam x64

The current source contains a build-specific profile and an experimental candidate-eligibility/loopback patch. That patch is **not** a complete Force Host implementation. The profile itself keeps `kSteamX64ForceHostRuntimeValidated` false. Do not describe the feature as a working host-election override. The existing static analysis documents that the patched branch is the first `JNZ` in a four-octet comparison for `127.0.0.1`; replacing it with an unconditional jump skips the remaining octet checks and therefore admits the entire `127.0.0.0/8` range at that test, not only `127.0.0.1`. This behavior must remain explicit in the UI/reporting and must not be called a generic NAT or matchmaking fix.

To establish the initial host-election path, the next static-analysis pass must identify, for this exact SHA:

1. the matchmaking path that constructs the candidate set;
2. the score inputs and their types (NAT, connectivity, upload/bandwidth, ping, CPU or other factors);
3. the comparator and tie-break behavior;
4. the selection point and the state transition that commits the initial host;
5. the caller/callee chain and all relevant data structures;
6. whether the same routine is used for initial selection and migration (do not assume it is).

For each candidate function, require a valid instruction-boundary decode, containing function range from PE `.pdata` where applicable, unwind metadata sanity, direct/indirect call references, and cross-references to the relevant global/DVAR slots. A string or RIP-relative load alone is only a lead.

### MW3 Steam x64

MW3 has a separate executable fingerprint and separate static-analysis verifier. Its candidate-comparator/evaluator chain is not evidence about MW2. Keep the MW3 initial-election and runtime-validation flags false until independently demonstrated. Do not reuse MW3 RVAs, DVAR slots, offsets, or structure layouts in the MW2 profile.

### IW4x reference boundary

IW4x is useful as a semantic reference for engine concepts and publicly visible x64 control flow. It is not a memory-layout authority for the Steam retail executable. The project's own source is available at https://github.com/iw4x/iw4x-client. Any transferred idea must be re-derived against the exact target binary.

The public MW2 Recompiled documentation also distinguishes the host of a match from a relay: the relay forwards traffic, while a player hosts the match; it separately describes host handoff/migration. This reinforces why lobby listing, host identity, and host election must not be conflated: https://github.com/PaulCombal/mw2-recompiled/blob/master/docs/relay.md

## 6. Required evidence before calling the parser live-validated

Synthetic tests are necessary but insufficient. The next validation package should contain:

1. a short PCAPNG captured during a real MW2 Steam lobby, including the initial partystate exchange;
2. a second capture with a lobby larger than 9 players and every continuation packet;
3. a capture with at least two players behind the same public NAT, if available;
4. the exact executable SHA-256 and game version used for the capture;
5. an independent MW2sa/MW2KT decode or a manually reviewed packet-field worksheet;
6. expected roster identities, host header endpoint, and local endpoint annotations.

For each capture, report raw packet count, unique datagrams, packet kinds, payload lengths, advertised count, per-packet decoded count, merged unique SteamID count, unresolved/ambiguous endpoints, and whether a complete `0x?4` packet was observed. Do not publish real player IPs or SteamIDs in public diagnostics; redact them or use stable per-capture hashes.

## 7. Regression matrix to preserve/extend

| Area | Required cases |
|---|---|
| Framing | truncated marker, wrong marker byte, unsupported packet type, short full header |
| Validation | invalid validation nibble, valid 0x4 and 0xC |
| Player record | empty/unterminated name, 64-byte boundary, UTF-8, control chars, truncated record |
| Multipart | 0x8 + one/many 0x9, duplicate SteamID, missing first half, expiry, lobby change |
| Counts | advertised vs per-packet vs merged count; explicit 0x4 completion only |
| NAT | shared public IP, shared IP:port ambiguity, unique internal endpoint, unknown port |
| Capture | Ethernet/VLAN, RAW, NULL/LOOP, bad IHL/Total Length, UDP truncation |
| IPv4 fragments | out-of-order, overlap, duplicate, timeout, cache limit, missing tail |
| Host labels | header endpoint known/unknown/ambiguous; never infer from roster order |
| Build profile | exact hash accepted; different hash rejected; missing runtime DLL handled clearly |

Run the existing `--self-test` suite in CI for every change to parser, capture, endpoint association, or profile gates. A green CI result proves the synthetic regression suite and build passed; it does not prove a real match was decoded correctly.

## 8. Current conclusion

The branch has meaningful parser protections and useful static-analysis infrastructure. The main remaining evidence gap is external validation against real captures and an independent decoder. The most valuable next input is a PCAPNG from the user's problematic 12–18-player lobby. Until that is available, roster edge cases can be strengthened synthetically, but real-world correctness must remain explicitly unconfirmed.
