# Recorded SyncResponse fixtures

Management `SyncResponse`s recorded from a real NetBird management server (the in-process one of the integration harness in `../nbharness`), redacted and stored as indented protojson. `../../fixtures_test.go` embeds them and runs the network map → `PreferredAddress` / `PreferredDomain` tests over them.

| File | Scenario | Wire form |
|---|---|---|
| `routes_legacy.json` | `routes` | `Version` 0, `NetworkMap` |
| `routes_envelope.json` | `routes` | `Version` 1 (`ComponentNetworkMap`), `NetworkMapEnvelope` |
| `full_legacy.json` | `full` | `Version` 0, `NetworkMap` |
| `full_envelope.json` | `full` | `Version` 1 (`ComponentNetworkMap`), `NetworkMapEnvelope` |

Each response is the first `Sync` message management sends to the peer `phone` (`100.64.10.5`, `fd00:1234:5678::a05` in `full`). The legacy form is recorded by announcing `SyncMessageVersion` 0 in the peer's system info, which makes management send the legacy `NetworkMap`; the envelope form uses the client default (the highest version). Both are recorded from the same account, one after the other.

## Scenarios

`routes` is the account `NBH_ROUTES=1` builds for `TestIntegrationPreferredRoutes`: `harness-echo-peer` (`100.64.1.1`) routes `10.99.0.0/24` (NetID `sb-lan`) and is an auto-applied exit node (`sb-exit`); no IPv6 overlay.

`full` (account overlay `100.64.0.0/16` and `fd00:1234:5678::/64`):

- Peers: `router-a` `100.64.1.1` / `::101` and `router-b` `100.64.1.2` / `::102` (online), `laptop-offline` `100.64.2.9` / `::209` (SSO login expired, so it is in `offlinePeers`).
- Static routes: `lab-lan` `10.99.0.0/24` and `lab-v6` `fd99:1::/48` via `router-a`; HA route `lab-ha` `10.88.0.0/16` served by `router-a` and `router-b`; `phone-lan` `172.20.0.0/16` served by the HA group of `phone` and `router-b` (an own-served route).
- Exit nodes: `exit-a` via `router-a` (auto-applied) and `exit-b` via `router-b` (`skipAutoApply`). Management adds the `-v6` `::/0` partner of each.
- Domain routes (`Network` `192.0.2.0/32`, `NetworkType` 3): `dom-app` `app.corp.example` (`keepRoute` false) and `dom-internal` `*.internal.example` (`keepRoute` true), plus the Network `corp-net` routed by `router-a` with resources `wiki` (`wiki.corp.example`), `services` (`*.svc.corp.example`) and `subnet` (`10.77.0.0/24`).
- DNS: the peer zone `netbird.selfhosted`, the custom zone `lab.example` (A, AAAA and CNAME records), a match-domain nameserver group for `match.example.org` and `corp.test`, and a primary nameserver group.

The tests rely on these names and addresses. The recorder pins the overlay addresses, so a re-recording keeps them.

## Re-recording

The recorder is `TestRecordFixtures` in `../nbharness/record_test.go`. It needs the NetBird fork checkout for its test store (`client/testdata/store.sql`). From the repository root:

```sh
cd protocol/netbird/testdata/nbharness
GOFLAGS=-mod=mod go test -c -o /tmp/nbharness.test .
NBH_STORE_SQL=/path/to/orchestra-netbird/client/testdata/store.sql \
NBH_RECORD_DIR="$PWD/../fixtures" \
  /tmp/nbharness.test -test.run '^TestRecordFixtures$' -test.v
cd ../../../..
go test -race -tags "with_netbird,nb_omit_acme,nb_omit_vnc,nb_omit_ssh,nb_omit_capture,nb_omit_metrics,nb_omit_tpm,nb_omit_socks5,nb_omit_rosenpass,nb_omit_gopacket" ./protocol/netbird/
```

Keep the harness's `replace github.com/netbirdio/netbird => ...` in `../nbharness/go.mod` on the same fork version as the main `go.mod`, so the fixtures match the decoder the endpoint links. Review the diff before committing it. The order of repeated fields may change between recordings, because management fills them from Go maps, and so may the serials. Everything else should stay the same.

## Redaction rules

The recorder applies these rules before anything reaches the disk:

- **WireGuard keys**: each peer's public key becomes `base64("nbfixture/<peer name>" zero-padded to 32 bytes)`, in string fields (`wgPubKey`, route `Peer`) and in bytes fields (the envelope's `wgPubKey`) alike. The tests compute the same value (`fixtureKey`). Private keys are never part of a `SyncResponse`. The recorder also fails if a real key is still present.
- **Credentials**: the relay and flow `tokenPayload` / `tokenSignature` and the TURN `user` / `password` become `REDACTED`. No setup key or JWT is part of a `SyncResponse`. The peers register with the public test setup key of NetBird's test store.
- **Random IDs**: route, policy, network, resource, zone and peer IDs (xids, which embed the recording time, a host hash and a process ID) become `fixtureidNNNNNNNNNNN`, numbered in creation order and kept consistent across the two forms of a scenario, as plain strings and inside bytes fields. The fixed group IDs `d4b6qkl2fvbs73b2hn5x` stay.
- **Host details**: the peers announce fixed system info (hostname = peer name, OS `ios` / `linux` / `darwin` version `1.0`). Nothing from the recording machine is sent. The signal URI's random local port becomes `10000`, and login times become 2026-01-01T00:00:00Z (`laptop-offline` stays expired).
- **Addresses**: only private, shared (`100.64.0.0/10`), loopback, ULA and documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).

`TestFixturesContainNoSecrets` enforces these rules on every fixture, raw and decoded. It fails on any 32-byte base64 value that is not a fixture key, JWT-shaped strings, PEM private keys, the test setup key, non-empty token, password, secret or key fields other than `REDACTED`, and public IPv4 or IPv6 addresses, in text and in the envelope's binary address fields. `TestFixtureProblems` checks that the check catches each of these.
