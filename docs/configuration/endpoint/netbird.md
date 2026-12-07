---
icon: material/new-box
---

# NetBird

Joins a NetBird network through the embedded NetBird client in userspace netstack mode. The endpoint is outbound-only and carries TCP and UDP. Only available with the `with_netbird` build tag, and only one `netbird` endpoint is supported per process.

### Structure

```json
{
  "type": "netbird",
  "tag": "nb",

  "management_url": "",
  "setup_key": "",
  "jwt_token": "",
  "private_key": "",
  "jwt_from_platform": false,
  "device_name": "",
  "config_path": "",
  "block_inbound": true,
  "disable_ipv6": false,
  "lazy_connection": false,
  "mtu": 0,
  "wireguard_port": 0,
  "log_level": "",
  "os_name": "",
  "os_version": "",
  "accept_default_resolvers": false,
  "exit_node": "",
  "disable_client_routes": false
}
```

### Fields

#### management_url

The NetBird management server. `https://api.netbird.io:443` is used by default.

#### setup_key

#### jwt_token

#### private_key

The credential. Exactly one of them is required, unless `jwt_from_platform` is set.

A setup key or a JWT registers the peer's WireGuard key, which is kept in `config_path`; later starts authenticate with that key alone.

#### jwt_from_platform

The credential comes from the platform (the containing app) instead of the configuration.

The endpoint may then start without a credential, with the WireGuard key persisted in `config_path` alone. When management requires a login (the peer is not registered yet, or its SSO session expired), the endpoint enters `NeedsLogin` and sends the platform notification `netbird-authentication`, which opens `orchestra://netbird/login?tag=<tag>`. It waits there, without retrying, until the app submits a credential through the command server:

* `NetBirdSubmitJWT`: a JWT from an SSO login the app ran (libbox `NewNetBirdLogin`, PKCE or device flow). It registers the peer, or renews the session of an expired one. On a connected endpoint it extends the SSO session in place.
* `NetBirdSubmitSetupKey`: a setup key the user entered. It registers the peer once and is not stored: setup-key peers do not expire, and later starts use the registered key from `config_path`. A connected endpoint rejects it.

Both return before the login completes; the outcome is reported by the NetBird status (`SubscribeNetBirdStatus`).

At most one credential may still be set.

#### device_name

The peer name reported to management. The platform device name, then the host name, is used by default.

#### config_path

The NetBird config file (WireGuard key, peer config). `netbird/config.json` is used by default.

#### block_inbound

Block inbound connections from NetBird peers. Enabled by default.

#### disable_ipv6

Disable the IPv6 overlay address.

#### lazy_connection

Override management's lazy connection setting.

#### mtu

MTU of the tunnel, 576 to 8192. NetBird's default of 1280 is used by default.

#### wireguard_port

The WireGuard listen port. NetBird's default of 51820 is used when omitted; `0` picks a random port.

#### log_level

The NetBird log level: `panic`, `fatal`, `error`, `warn`, `info`, `debug` or `trace`. `info` is used by default.

#### os_name

#### os_version

The operating system reported to management for posture checks. The platform's values are used by default.

#### accept_default_resolvers

Let the [NetBird DNS server](../../dns/server/netbird/) answer every domain when management configures a primary nameserver group.

#### exit_node

The network ID of the NetBird exit node to use. None by default: exit nodes that management applies automatically are deselected.

#### disable_client_routes

Ignore the network routes management offers.
