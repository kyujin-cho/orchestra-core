# Orchestra: cross-overlay isolation

Traffic that arrives from one overlay (`ts` Tailscale, `nb` NetBird, `wg` WireGuard) must never be routed out another overlay, out `direct`, or resolved by the phone's DNS router. [`isolation-template.json`](isolation-template.json) is the reference configuration that enforces this with sing-box v1.15.0-alpha.17 rules. JSON configs can't carry comments, so the notes for it live here.

## Rule set

Every endpoint ingress path sets `metadata.Inbound` to the endpoint tag: L4 connections (`NewConnectionEx` / `NewPacketConnectionEx`), L3 flows (`JudgeFlow` → `PreMatch`) and DNS (`NewDNSPacket`, Tailscale's peer DNS query handler). The phone's own traffic comes in as `tun-in`.

`route.rules`, in this order:

| # | Rule | Why |
|---|---|---|
| 0 | `{"inbound": ["ts", "nb", "wg"], "action": "reject", "method": "drop"}` | Drops all overlay ingress, on the L4 and the L3/PreMatch paths. `drop` sends no RST and skips the default reject's flood logic. |
| 1 | `{"action": "sniff"}` | Only reached by phone traffic. |
| 2 | `{"protocol": "dns", "action": "hijack-dns"}` | Only reached by phone traffic. |
| 3 | `{"network": "icmp", "ip_cidr": [...], "action": "reject"}` | See ICMP below. |
| 4–6 | `{"preferred_by": ["nb"|"ts"|"wg"], "action": "route", "outbound": ...}` | Overlay routes, NetBird first (decision D10). |
| final | `direct` | |

`dns.rules`, in this order:

| # | Rule | Why |
|---|---|---|
| 0 | `{"inbound": ["ts", "nb", "wg"], "action": "reject"}` | DNS packet hijacks and Tailscale peer DNS queries go straight to the DNS router without passing `route.rules`, so this rule is needed as well. A rejected query is answered with REFUSED. |
| 1 | `{"preferred_by": ["nb-dns"], "server": "nb-dns"}` | NetBird names (peer zone, custom zones, match-domain nameserver groups, domain routes) go to the `netbird` DNS server. |
| 2 | `{"preferred_by": ["ts-dns"], "action": "route", "server": "ts-dns"}` | MagicDNS names go to the `tailscale` DNS server. |
| final | `local` | Everything else uses the phone's resolver. `nb-dns` must not be `final`: NetBird's resolver answers REFUSED for names it doesn't handle. |

If `accept_default_resolvers` is ever turned on for `nb`, `preferred_by: ["nb-dns"]` matches every name; move the `ts-dns` rule above it (but still after rule 0).

Both isolation rules must stay at **index 0**. A `hijack-dns` placed before route rule 0 would let a tailnet peer resolve company names through the NetBird DNS server, and a `preferred_by` or `ip_cidr` route placed before it would forward peer traffic into another overlay. `sniff` and `resolve` don't end the rule walk, but they would still run sniffing and DNS lookups for hostile traffic.

Endpoint control traffic (Tailscale control/DERP, WireGuard peer UDP, NetBird management/signal/relay/ICE) uses the endpoints' own dialers and never passes the route rules, so the isolation rules neither break it nor need exceptions for it. Hairpin traffic (`ts` → `ts`) is rejected too, which is what a client-only phone wants.

## ICMP to NetBird peers

In Design 1 `nb` is L4 only (`Network()` is TCP and UDP, and it's not a `FlowOutbound`). Without rule 3, `PreMatch` returns Continue for an ICMP echo to a NetBird peer, `JudgeFlow` turns that into `ActionAccept`, and sing-tun's Go stack answers the echo itself (`answerEcho`). `ping <netbird-peer>` then "succeeds" even when the peer is offline. Rule 3 turns this into `ActionReject`, which makes sing-tun send an ICMP unreachable.

- Use a plain reject. `"method": "reply"` returns no error, which `PreMatch` treats as Continue for ICMP, so it would bring the fake echo back.
- After 50 rejects in 30 seconds the default reject method switches to a silent drop for a while. Ping then times out instead of reporting unreachable, which is still not a fake reply.
- `100.92.0.0/16` in the template is a **placeholder**. Replace it with the company's NetBird overlay range plus its routed prefixes. The NetBird endpoint's `preferred_by` deliberately matches exact peer addresses only (never the overlay /16, decision D10), but a static ICMP rule can't follow the peer list, so it has to use the range. Keep it from overlapping the tailnet's addresses: an overlapping range would also reject ping to those Tailscale peers.
- Drop the rule if Design 2 (an L3 NetBird endpoint) is ever adopted.

## Known gap: host-addressed packets (`JudgeHostFlow`)

The Tailscale and WireGuard endpoints check, before calling `adapter.JudgeFlow`, whether a peer packet is addressed to the endpoint's **own** overlay address. Such packets go through `adapter.JudgeHostFlow` straight into the host TUN port **without evaluating `route.rules`**, so route rule 0 doesn't see them. They can only reach sockets on the phone itself, never another overlay, `direct` or the internet, so the cross-overlay invariant still holds. NetBird isn't affected in Design 1: it isn't a `FlowOutbound`, and `block_inbound: true` drops peer-initiated packets in NetBird's own filter before sing-box sees them.

## Other template notes

- All credentials are placeholders (an all-zero setup key and WireGuard keys). `sing-box check` passes on the file as is.
- `nb-dns` is the `netbird` DNS server type (docs/configuration/dns/server/netbird.md), bound to the `nb` endpoint.
- `route.default_domain_resolver` is set because the WireGuard peer address is a domain name.
- `nb` runs with `block_inbound: true` and has no `state_path` option (its state stays in memory).

## Tests

`protocol/netbird/isolation_test.go` loads the route and DNS rules from this template and runs them in a real box whose `ts`, `nb` and `wg` endpoints, `direct` outbound and DNS servers are fakes. The real `netbird` DNS server needs a connected endpoint, so the fake `nb-dns` prefers the company zone the way the real one would after a network map sync. The fakes inject traffic with `metadata.Inbound` set the way the real endpoints do, and record every dial, packet listener, L3 packet and DNS query they receive. The tests cover:

- L4 TCP and UDP, L3/PreMatch TCP, UDP and ICMP, and DNS (packet hijack, peer DNS query, UDP flow to port 53) for ts→nb, ts→wg, nb→ts, nb→wg, wg→ts and wg→nb. Nothing may reach any outbound or DNS server.
- A control box without the two index-0 rules, where the same injections do reach the other overlay or a DNS server. This proves the tests can fail.
- ICMP from the phone to online and offline NetBird peers gets `ActionReject`; without rule 3 it gets `ActionAccept` (the fake echo). ICMP to Tailscale and WireGuard peers still flows.
- Phone traffic still reaches every overlay, `direct` and `nb-dns`.
- The rule order of the template, and `sing-box check` on it (skipped unless `with_tailscale` and `with_wireguard` are also set).

```sh
go test -tags with_netbird,nb_omit_acme,nb_omit_vnc,nb_omit_ssh,nb_omit_capture,nb_omit_metrics,nb_omit_tpm,nb_omit_socks5,nb_omit_rosenpass,nb_omit_gopacket \
  -ldflags -checklinkname=0 -run TestIsolation ./protocol/netbird/
```
