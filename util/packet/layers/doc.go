// Package layers is the subset of github.com/google/gopacket/layers that the
// userspace firewall (client/firewall/uspfilter and its conntrack package) and
// the in-memory DNS service (client/internal/dns) use.
//
// By default every identifier is an alias of the github.com/google/gopacket/layers
// one, so default builds behave exactly as before.
//
// With the nb_omit_gopacket build tag the package uses its own implementation
// of the IPv4, IPv6 (including inline hop-by-hop), TCP, UDP, ICMPv4, ICMPv6,
// ICMPv6 echo and Ethernet layers instead. The decoding and serialization code
// is adapted from gopacket v1.1.19 (see LICENSE.gopacket) and keeps its
// semantics, but github.com/google/gopacket/layers is not linked. That package
// fills about 7.5 MB of package-level tables (65,536-entry EthernetType and
// PPPType metadata, error decoders and port maps) in init(), and the GC scans
// them on every cycle. That cost matters in an iOS Network Extension with a
// 50 MiB memory limit.
//
// Differences under nb_omit_gopacket, none of which the callers depend on:
//   - Layer types are not registered with gopacket, so LayerType.String
//     returns the number (for example "44" instead of "TCP"), and the layers
//     cannot be decoded through gopacket.NewPacket with a LayerType as the
//     first decoder. Use IPv4Decoder and IPv6Decoder instead.
//   - NextLayerType only reports the layers this package implements. TCP and
//     UDP always report gopacket.LayerTypePayload (no port-based application
//     layer detection), and protocols without an implementation here report
//     gopacket.LayerTypePayload. A DecodingLayerParser stops at the same layer
//     either way, because it has no decoder for those application layers.
//   - TCPPort and UDPPort format as plain numbers, without IANA service names.
//   - IPv6 serialization does not support hop-by-hop headers or jumbograms.
package layers
