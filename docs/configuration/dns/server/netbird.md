---
icon: material/new-box
---

# NetBird

### Structure

```json
{
  "dns": {
    "servers": [
      {
        "type": "netbird",
        "tag": "",

        "endpoint": "nb"
      }
    ]
  }
}
```

### Fields

#### endpoint

==Required==

The tag of the NetBird endpoint. At most one `netbird` DNS server can use an endpoint.

Queries are forwarded to NetBird's own in-memory resolver (the last usable address of the NetBird network, port 53) through the endpoint, over UDP and retried over TCP when the answer is truncated. NetBird answers them: peer names, custom zones, match-domain nameserver groups and domain routes, exactly as the official client does.

For a name of a selected NetBird domain route, the A and AAAA addresses of the answer are added to the endpoint's preferred addresses before the answer is returned, so a following connection matched by a route rule with `preferred_by` the endpoint goes through NetBird.

### Preferred domains

Use the server with a DNS rule `preferred_by`. It matches the NetBird peer zone, custom zones, the domains of match-domain nameserver groups and the domains of selected domain routes (`*.example.com` matches strict subdomains, other entries match exactly).

NetBird's resolver has no fallback: it answers `REFUSED` for a name it does not handle. Do not use this server as `final`.

A primary (route-all) nameserver group is ignored by default, so names outside NetBird stay on your other resolvers. To send every name to NetBird's resolver when the network has a primary nameserver group, set `accept_default_resolvers` on the NetBird endpoint; the rule then matches every domain, so place rules for other overlays (for example `preferred_by` a Tailscale DNS server) before it.

### Example

```json
{
  "dns": {
    "servers": [
      {"type": "local", "tag": "local"},
      {"type": "netbird", "tag": "nb-dns", "endpoint": "nb"}
    ],
    "rules": [
      {"preferred_by": ["nb-dns"], "server": "nb-dns"}
    ],
    "final": "local"
  },
  "route": {
    "rules": [
      {"preferred_by": ["nb"], "outbound": "nb"}
    ]
  }
}
```
