# Capture case study: UDP lobby with external manager suspected

**Capture date:** 2026-12-12  
**Window:** 16:00:42–16:03:05 local capture clock (143 seconds)  
**Input:** user-provided PCAP, Ethernet link type  
**Handling:** analysis performed locally; this document intentionally omits public IP addresses, local addresses, SteamIDs, and raw packet payloads.

## User-provided context

The user reports that the lobby was likely influenced by a room manager, possibly IW4x, with Force Host and other tools active. This is contextual information, not independently established by the packet capture. The capture must therefore be analyzed as a potentially modified/non-standard MW2 session rather than assumed to be an unmodified Steam matchmaking session.

## Capture facts

- 6,800 captured frames; all decoded as IPv4/UDP in this file.
- Ethernet link-layer capture; no VLAN tags or IPv4 fragments were observed in this capture.
- 25 remote endpoints were listed by the accompanying diagnostic report.
- The diagnostic report counted 4,773 outbound and 1,968 inbound packets across its remote-endpoint accounting. This differs from the total PCAP frame count because the file also contains local/multicast/broadcast traffic and may use different endpoint inclusion rules.
- No partystate marker was found by the accompanying diagnostic. Independent payload scanning likewise found no partystate string.
- Consequently, no partystate lobby ID, advertised player count, or host endpoint can be recovered from this capture.

## Strong active peer candidate (not proven host)

One remote endpoint (redacted here as **Endpoint A**) exchanged 5,601 UDP datagrams with the local machine over approximately 143 seconds:

- 4,178 datagrams local → Endpoint A.
- 1,423 datagrams Endpoint A → local.
- Approximately 699,933 bytes of UDP payload in both directions combined.
- Most payloads were small binary datagrams, with common lengths around 48–86 bytes; inbound examples included payloads around 197–280 bytes.
- Six packets from the local machine to Endpoint A contained the OOB command string ihear.

This makes Endpoint A the strongest observed active gameplay-peer candidate in this capture. It is not sufficient to call it the host: a relay, proxy, modified room manager, or another forwarding service could produce a similar traffic concentration. Do not auto-label this endpoint as host in the application.

## OOB / textual command observations

The packet scan found these OOB command prefixes:

| Command prefix | Count | Safe interpretation |
|---|---:|---|
| ping | 397 | OOB ping requests |
| pinga | 363 | OOB ping responses |
| vt | 20 | Unclassified short OOB command; requires source-level confirmation |
| ihear | 6 | Unclassified OOB command observed toward Endpoint A |
| R | 2 | Binary/structured OOB prefix; not enough context to assign meaning |
| RA 46 | 2 | OOB command sent by local endpoint; meaning not established |
| disconnect EXE_TIMEDOUT | 1 | Explicit disconnect reason received |
| R...endparty PLATFORM_DISCONNECTED_FROM_SERVER | 2 | Explicit platform-disconnect/endparty message received |

No getplaylist or playlistResponse plaintext command was found in the packet payload scan. The diagnostic text's note about playlist hash/protobuf handling describes program capability and a warning, not evidence that playlist exchange occurred in this capture.

The command names ihear, vt, R, and RA 46 are preserved as observations only. Their semantics must not be inferred from the names. Search-engine results did not provide authoritative confirmation for ihear in IW4x source.

## What this says about IW4x / Force Host

Official IW4x documentation describes IW4x as a modified MW2 client with support for dedicated servers, matchmaking with friends, mods, and custom modes. Its server documentation also describes dedicated and party-style server configurations. This confirms that an IW4x-influenced environment can differ materially from stock Steam peer-hosted matchmaking.

However, the capture does not fingerprint the client binary, identify an IW4x build, show a Force Host activation, or prove which player won host election. It contains no partystate header and no explicit Force Host marker. The user's observation is valuable context, but packet evidence alone cannot confirm the specific manager/tool.

## Implications for MW-Lobby-Admin

1. Do not rely on partystate as the only source of session state. Add a separate protocol-observation layer for OOB command families and non-partystate peer traffic.
2. Keep **active gameplay peer**, **relay/proxy candidate**, **partystate-announced host**, **roster-associated host**, and **initially elected host** as separate UI states.
3. When partystate is absent, display **Host não identificado** and optionally **Peer ativo dominante (não confirmado)** with packet/byte metrics.
4. Add protocol profiles for stock Steam MW2 and IW4x/modified sessions. Do not merge their parsers or assume shared offsets/semantics.
5. Preserve unknown OOB payloads as bounded hex samples in local diagnostics, with IP/SteamID redaction and payload-size limits.
6. Add regression fixtures for the observed command prefixes and binary packet-length distribution, but do not label unknown commands until verified against authoritative source or controlled captures.
7. Treat disconnect EXE_TIMEDOUT and PLATFORM_DISCONNECTED_FROM_SERVER as explicit platform/session lifecycle evidence, separate from game-host identity.
8. A second capture is required: ideally before the room starts, during lobby setup, at match start, and during active gameplay. If possible, record whether the manager is IW4x, the exact client build/hash, and which Force Host option was enabled.

## External reference boundary

The official IW4x project and documentation are useful for defining what an IW4x environment can do, but they do not prove that this particular capture came from IW4x:
- https://github.com/iw4x/iw4x-client
- https://docs.iw4x.io/
- https://docs.iw4x.io/hosting/server-hosting/

A public third-party MW2 Lobby Tools project documents Force Host and lobby-management features for the Steam MW2 executable, demonstrating that non-IW4x managers also exist. Therefore, the user's possibly-IW4x identification should remain a hypothesis until the exact tool or executable is identified:
- https://github.com/Scoudcorp/MW2-Lobby-Tools

## Conclusion

This is not a clean partystate-based lobby capture. It shows a highly active bidirectional UDP peer plus many low-volume OOB ping exchanges, and it contains explicit platform disconnect messages. The dominant peer is a strong candidate for the gameplay data path, but the capture does not distinguish a player-host from a relay/proxy or prove Force Host. The next engineering task is to build a **modified-session protocol profile** and collect a capture spanning lobby formation through gameplay, with the room manager/build identified.