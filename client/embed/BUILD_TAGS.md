# Footprint build tags, version stamp, network changes and SSO login for `client/embed`

These opt-in build tags drop client features that an embedded client, such as
one running inside an iOS Network Extension, does not need. They follow
Tailscale's `ts_omit_*` convention. Without any of them the build is
unchanged.

| Tag | Leaves out | Removes from the `client/embed` graph | When the feature is requested |
|---|---|---|---|
| `nb_omit_acme` | `encryption/route53.go`, `encryption/letsencrypt.go` (server-only ACME and Route53 helpers) | `libdns/route53`, `aws-sdk-go-v2`, `smithy-go`, `certmagic`, `acmez`, `zerossl` | Not applicable: only the management, signal, relay and combined servers call these helpers, and they don't build with this tag. |
| `nb_omit_vnc` | `client/internal/engine_vnc*.go` | `client/vnc`, `client/vnc/server` (desktop platforms; iOS and Android never link it) | `updateVNC` returns an error when `ServerVNCAllowed` is set and inbound is not blocked. The engine logs it as a warning. |
| `nb_omit_ssh` | `client/internal/engine_ssh.go` (the SSH server half). The SSH client config helpers in `engine_ssh_client.go` stay. | `client/ssh/server`, `client/ssh/detection`, `gliderlabs/ssh`, `pkg/sftp`, `creack/pty` | `updateSSH` returns an error when the server is allowed locally, enabled by management and inbound is not blocked. The engine logs it as a warning. |
| `nb_omit_capture` | `client/embed/capture.go`, `client/internal/engine_capture.go` | `util/capture` | `Client.StartCapture` returns an error. Kernel-mode `Engine.SetCapture` fails the same way. |
| `nb_omit_metrics` | `client/internal/metrics/{metrics_default,prometheus}.go` | `prometheus/client_golang`, `prometheus/common`, `prometheus/client_model` | `NewClientMetrics` returns nil, as on WASM. Nothing is collected or pushed. A warning is logged if `NB_METRICS_PUSH_ENABLED` asks for push. |
| `nb_omit_tpm` | `client/internal/certproof/store_tss2.go` | `client/internal/tpm`, `google/go-tpm` | Loading a `TSS2 PRIVATE KEY` certificate key fails with an error. |
| `nb_omit_socks5` | `client/iface/netstack/proxy.go` | `things-go/go-socks5` | `netstack.NewSocks5` returns an error, so a netstack device created without `NB_NETSTACK_SKIP_PROXY=true` fails. `client/embed` always sets that variable. |
| `nb_omit_rosenpass` | `client/internal/rosenpass/{manager,netbird_handler}.go` | `cunicu.li/go-rosenpass`, `cloudflare/circl` (the cunicu fork) | `rosenpass.NewManager` returns an error, so `Options.EnableRosenpass` makes engine start fail. The client never quietly runs without the post-quantum key exchange. |
| `nb_omit_gopacket` | Nothing. `util/packet/layers` switches from aliases of `google/gopacket/layers` to its own IPv4, IPv6, TCP, UDP, ICMPv4, ICMPv6 and Ethernet layers. | `google/gopacket/layers` (about 7.5 MB of tables written in `init()`). `google/gopacket` itself stays. | Not applicable: the userspace firewall, conntrack and the in-memory DNS service behave the same. See below. |

Build the embed client with all of them:

```sh
go build -tags "nb_omit_acme nb_omit_vnc nb_omit_ssh nb_omit_capture nb_omit_metrics nb_omit_tpm nb_omit_socks5 nb_omit_rosenpass nb_omit_gopacket" ./client/embed
```

## Scope and caveats

- The tags are meant for `client/embed` builds. The daemon (`client/server`, and
  so the `netbird` CLI in `./client`) reads SSH and VNC session status and the
  Prometheus registry, and doesn't build with `nb_omit_ssh`, `nb_omit_vnc` or
  `nb_omit_metrics`.
- `nb_omit_gopacket` is not limited to `client/embed`: the daemon builds and
  works with it too. Other `google/gopacket/layers` importers outside the embed
  graph (`util/capture`, the Linux-only `wgproxy` and `sharedsock` code) keep
  using it.
- On darwin, `ebitengine/purego` stays because `certproof`, `ipcauth` and
  `gopsutil` also import it. It isn't linked on iOS.
- `go mod tidy` loads packages for every build tag, so a module that depends on
  this one still needs the `github.com/cloudflare/circl` replace from this
  module's `go.mod` for tidy to succeed, even if it only builds with
  `nb_omit_rosenpass`.

## Verifying

`go list -deps` with the tags shows what is left. For example, for iOS:

```sh
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 go list -deps -tags "<tags>" ./client/embed \
  | grep -E 'aws-sdk|smithy|certmagic|client/vnc|client/ssh/server|gliderlabs|sftp|creack/pty|prometheus|go-tpm|go-socks5|go-rosenpass|circl|gopacket/layers'
```

This should print nothing.

## `nb_omit_gopacket`

`google/gopacket/layers` fills its `EthernetTypeMetadata` and
`PPPTypeMetadata` (65,536 entries each), the matching error decoder tables and
the TCP and UDP port tables in `init()`: about 7.45 MB of BSS, plus 466 KB of
init heap. Those pages count towards `phys_footprint` before the client is even
created, and they hold pointers, so the GC scans them on every cycle. The
maintained fork `github.com/gopacket/gopacket` leaves most of the table
untouched at init, but the first GC cycle faults it in all the same (measured
on darwin: +0.8 MB at idle, +5.5 to 6.7 MB once a GC has run).

The userspace firewall (`client/firewall/uspfilter`, its `conntrack` package)
and the in-memory DNS service (`client/internal/dns`) import
`util/packet/layers` instead. Without the tag it aliases every type, constant
and function they use to `google/gopacket/layers`, so default builds are
unchanged. With the tag it uses decoding and serialization code adapted from
gopacket v1.1.19 (BSD-3, see `util/packet/layers/LICENSE.gopacket`) and nothing
fills a table at init. `gopacket.DecodingLayerParser`, `gopacket.NewPacket` and
the serialize buffer still come from `google/gopacket`. The differences,
none of which the callers depend on, are listed in the package documentation:
layer types aren't registered with gopacket (`LayerType.String()` prints the
number), no application layer is detected by port, ports format without IANA
names, and IPv6 hop-by-hop headers and jumbograms can't be serialized.

Measured on darwin/arm64 with a program that links `client/embed` with all the
tags above (`/usr/bin/time -l`, peak memory footprint, three runs each):

| | idle | after two GC cycles |
|---|---|---|
| without `nb_omit_gopacket` | 16.9 to 17.5 MB | 21.2 to 21.7 MB |
| with `nb_omit_gopacket` | 9.4 to 9.6 MB | 12.6 to 13.8 MB |

The stripped binary is 1.4 MB smaller, and the init heap is 465 KB smaller.

`util/packet/layers/parity_test.go` (built only with the tag) compares both
implementations: the firewall's `DecodingLayerParser` setup, direct transport
decoding and `gopacket.NewPacket` over about 57,000 generated and mutated
packets and 200,000 random ones, serialization of the packet tracer's and the
DNS service's packets, and the `String()` output of every ICMP type and code.
`FuzzDecodeParity` keeps fuzzing the decoders against each other:

```sh
go test -tags nb_omit_gopacket -run '^$' -fuzz FuzzDecodeParity -fuzztime 2m ./util/packet/layers
```

The `uspfilter`, `conntrack` and `client/internal/dns` tests pass with and
without the tag.

## Version stamp and reported identity

On every login and meta sync the client sends `PeerSystemMeta` to management.
The dashboard shows it, and posture checks evaluate it.

| Field | Source | Notes |
|---|---|---|
| `goOS` | Go runtime | `ios` under `GOOS=ios`. Management's OS version check switches on it. |
| `OS`, `kernel` | `Options.OSName` on iOS, detected elsewhere | Without it iOS reports the placeholder `sysName`. |
| `OSVersion`, `kernelVersion` | `Options.OSVersion` on iOS, detected elsewhere | Without it iOS reports the placeholder `swVersion`. |
| `netbirdVersion` | `version.version`, set with `-ldflags` | `development` unless stamped (see below). |
| `uiVersion` | gRPC `user-agent` starting with `netbird` | Empty: the embed client sets no user agent and must not claim a NetBird UI. |
| `hostname` | `Options.DeviceName` | Use a name that identifies the embedder, such as `<user>-iphone-orchestra`. |

### OS name and version on iOS

Go can't detect the iOS name and version, so an embedder on iOS must pass them,
for example from `UIDevice.current.systemName` and `systemVersion`:

```go
client, err := embed.New(embed.Options{
	DeviceName: "alice-iphone-orchestra",
	OSName:     "iOS",
	OSVersion:  "26.1",
	// ...
})
```

`OSVersion` must be a plain dotted version: management parses it with
`hashicorp/go-version` for the OS version posture check. A check with no iOS
entry fails every iOS peer. Without these options iOS reports `sysName` and
`swVersion`, which fail any OS version check. Other platforms detect the values
themselves and ignore the options.

### Stamping the version

An unstamped build reports `development`. That isn't a version, so
`version.MeetsMinVersion` returns an error and management's NB version posture
check fails whatever the minimum is.

Orchestra builds stamp the NetBird release the fork is based on, with a suffix
that marks the fork. The default build stays unstamped; only orchestra builds
pass this flag:

```sh
go build -ldflags "-X github.com/netbirdio/netbird/version.version=0.84.1-orchestra" ...
```

Management cuts everything after the first `-` before comparing, so
`0.84.1-orchestra` is checked as `0.84.1`. It passes a minimum of `0.84.1` or
lower and fails `0.84.2` or `0.85.0`. `version/fork_version_test.go` pins this
down.

**Rebase obligation:** the number must be the NetBird release the fork is based
on. If a network raises its NB version minimum above it, rebase the fork onto
that NetBird release and raise the stamp with it. Stamping a higher number
without the rebase would misreport the engine.

### Tests

- `client/system/info_ios_test.go` (iOS only): `GetInfo` reports `goOS=ios` and
  the OS name and version from the context, and the placeholders without them.
- `client/embed/identity_test.go`: logs in to an in-process management server,
  reads the peer's stored meta back and runs management's `NBVersionCheck` and,
  on iOS, `OSVersionCheck` against it. `TestClientPostureGatedPolicy` gates a
  policy on those posture checks, checks that the client sees the destination
  peer, and checks that it loses the peer once the NB version minimum is raised
  above the fork's base. It needs the version stamp and skips without it:

```sh
go test -ldflags "-X github.com/netbirdio/netbird/version.version=0.84.1-orchestra" \
  -run 'TestClientReportedIdentity|TestClientPostureGatedPolicy' ./client/embed
```

Run the same tests on the iOS simulator to cover the OS fields.

## Network changes

In netstack mode, which `client/embed` uses unless `Options.NoUserspace` is set,
the engine runs no network monitor, and on iOS and Android the monitor is a stub
anyway. Without help, a Wi-Fi/cellular handoff or a wake from sleep is only
noticed when the old management, signal and relay connections time out, which
takes tens of seconds. The embedder reports network changes instead, through
the same handling NetBird's iOS and Android SDKs use:

| Call | When | Effect |
|---|---|---|
| `SetNetworkAvailable(false)` | The OS has no usable network (path unsatisfied, airplane mode). | Closes the management, signal and relay connections and parks every reconnect loop (connect loop, management and signal streams, relay, peer guards) until the network is back. |
| `SetNetworkAvailable(true)` | A usable network is back (path satisfied). | The parked loops retry at once with a fresh backoff. |
| `NotifyNetworkChange()` | The default interface changed, or the device woke. | Marks the management, signal and relay connections stale and closes them after a 500 ms settle delay, so they redial over the new network at once. The engine and peer tunnels stay up. |

Both methods return at once and are safe for concurrent use, before `Start`,
while `Start` runs and after `Stop`. The availability belongs to the `Client`
and carries over to the next `Start`; a `Start` begun while the network is
reported unavailable waits for it, or for its context to expire. Every `Client`
starts out available.

sing-box drives them from its default interface monitor (`NWPathMonitor` on
Apple platforms), in the endpoint's `InterfaceUpdated`:

```go
if networkManager.DefaultNetworkInterface() == nil {
	client.SetNetworkAvailable(false)
} else {
	client.SetNetworkAvailable(true)
	client.NotifyNetworkChange()
}
```

Don't call `NotifyNetworkChange` on updates that keep the same default
interface: each call cuts and redials the control plane connections.

With `Options.NoUserspace` the handling is wired up only where the NetBird
daemon would wire it up (its own network monitor runs, with advanced routing),
and the reports have no effect elsewhere.

`client/embed/netevents_test.go` runs a client against in-process management,
signal and relay servers and checks from the server side that
`NotifyNetworkChange` and `SetNetworkAvailable(false)` cut the client's
connections, that management and signal are not redialed while offline, and
that all three reconnect within seconds. It runs on the iOS simulator too.

## SSO login

`LoginFlow` runs NetBird's interactive SSO login and yields the JWT that
`Options.JWTToken` and `Client.ExtendAuthSession` take. It does not register the
peer; whoever holds the token does. It wraps `client/internal/auth`, which embed
already links, so it adds nothing to the build and works with every `nb_omit_*`
tag.

`NewLoginFlow` asks management for its SSO configuration
(`GetPKCEAuthorizationFlow`, `GetDeviceAuthorizationFlow`) and picks a flow:

| `Kind()` | Chosen when | `LoginInfo` |
|---|---|---|
| `pkce` | Management offers PKCE, one of its redirect ports is free, and `PreferDeviceFlow` is not set. | `URL` is the IdP authorize URL. The IdP redirects to `http://localhost:<port>/`, which a listener in this process answers. |
| `device` | `PreferDeviceFlow` is set, or PKCE is not configured or none of its redirect ports is free. | `URL` is the verification URI, with the code filled in where the IdP supports it. `UserCode` is the code to confirm. |

Management decides the token kind (ID or access token) and the audience, and
`Wait` returns whichever it asks for. The PKCE redirect listener binds
127.0.0.1 and ::1 only (NetBird's daemon binds every interface), so nothing off
the device can reach it, and it is listening before `Start` returns. Tokens are
never logged.

Usage, in the app that shows the browser:

```go
flow, err := embed.NewLoginFlow(ctx, embed.LoginOptions{
	ManagementURL: mgmURL,
	LoginHint:     lastEmail,    // optional
	SessionExtend: reauth,       // renewing an existing peer's session
})
if err != nil { ... }            // no SSO configured: use a setup key
defer flow.Close()
info, err := flow.Start(ctx)     // show info.URL (and info.UserCode for "device")
jwt, err := flow.Wait(ctx)       // blocks until the user has signed in
```

`Close` (or cancelling `Wait`'s context) ends the flow, closes the listener and
stops polling. A flow runs once; start a new one to retry.

### On iOS

Run the login in the containing app, not in the Network Extension: it needs a
browser and the user, and the extension has a 50 MiB memory limit.

1. Call `NewLoginFlow` and `Start` from the foreground app.
2. PKCE: open `LoginInfo.URL` in an `ASWebAuthenticationSession`. The IdP
   redirects to `http://localhost:<port>/`, and the Go listener in the same app
   process receives it while the app is in the foreground. The session never
   sees a callback URL scheme, so when `Wait` returns, cancel the session to
   dismiss the sheet. If the user closes the sheet first, call `Close`.
3. Device flow: show `LoginInfo.UserCode` and open `LoginInfo.URL` (or let the
   user open it on another device). The flow polls the IdP until the user
   approves or `LoginInfo.ExpiresAt` passes.
4. Hand the token to the extension, in sing-box with
   `CommandClient.NetBirdSubmitJWT(tag, jwt)`, which calls `ExtendAuthSession`
   or restarts the client with `Options.JWTToken`. Don't store the token: it is
   single-use, and only the WireGuard key in the profile config persists.

The IdP client must accept `http://localhost:<port>/` as a redirect URI for
PKCE, or management must offer the device flow. Which one an IdP allows is a
deployment question; `LoginFlow` supports both and falls back to the device flow
on its own.

`client/embed/login_test.go` runs both flows end to end against a fake OIDC
provider and in-process management, checks that `PreferDeviceFlow`, the
fallback, `Close` and cancellation behave and leave no goroutines or listeners
behind, and registers a peer with the resulting token. It runs on the iOS
simulator too.
