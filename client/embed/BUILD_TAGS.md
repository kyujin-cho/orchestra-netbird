# Footprint build tags for `client/embed`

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

Build the embed client with all of them:

```sh
go build -tags "nb_omit_acme nb_omit_vnc nb_omit_ssh nb_omit_capture nb_omit_metrics nb_omit_tpm nb_omit_socks5 nb_omit_rosenpass" ./client/embed
```

## Scope and caveats

- The tags are meant for `client/embed` builds. The daemon (`client/server`, and
  so the `netbird` CLI in `./client`) reads SSH and VNC session status and the
  Prometheus registry, and doesn't build with `nb_omit_ssh`, `nb_omit_vnc` or
  `nb_omit_metrics`.
- `google/gopacket/layers` stays: `uspfilter`, `conntrack` and
  `client/internal/dns` still import it.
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
  | grep -E 'aws-sdk|smithy|certmagic|client/vnc|client/ssh/server|gliderlabs|sftp|creack/pty|prometheus|go-tpm|go-socks5|go-rosenpass|circl'
```

This should print nothing.
