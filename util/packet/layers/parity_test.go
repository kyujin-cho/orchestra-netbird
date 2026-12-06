//go:build nb_omit_gopacket

package layers

// These tests compare this package with github.com/google/gopacket/layers,
// which the test binary may link even though the package itself must not.

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	gl "github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLayerTypesMatchGopacket(t *testing.T) {
	pairs := []struct {
		lite, gp gopacket.LayerType
	}{
		{LayerTypeEthernet, gl.LayerTypeEthernet},
		{LayerTypeICMPv4, gl.LayerTypeICMPv4},
		{LayerTypeIPv4, gl.LayerTypeIPv4},
		{LayerTypeIPv6, gl.LayerTypeIPv6},
		{LayerTypeTCP, gl.LayerTypeTCP},
		{LayerTypeUDP, gl.LayerTypeUDP},
		{LayerTypeIPv6HopByHop, gl.LayerTypeIPv6HopByHop},
		{LayerTypeICMPv6, gl.LayerTypeICMPv6},
		{LayerTypeICMPv6Echo, gl.LayerTypeICMPv6Echo},
	}
	for _, p := range pairs {
		require.Equal(t, p.gp, p.lite, p.gp.String())
	}
	require.Equal(t, gl.EndpointIPv4, endpointIPv4)
	require.Equal(t, gl.EndpointIPv6, endpointIPv6)
	require.Equal(t, gl.EndpointMAC, endpointMAC)
	require.Equal(t, gl.EndpointTCPPort, endpointTCPPort)
	require.Equal(t, gl.EndpointUDPPort, endpointUDPPort)
}

func TestStringsMatchGopacket(t *testing.T) {
	for v := 0; v <= 0xffff; v++ {
		require.Equal(t, gl.ICMPv4TypeCode(v).String(), ICMPv4TypeCode(v).String())
		require.Equal(t, gl.ICMPv6TypeCode(v).String(), ICMPv6TypeCode(v).String())
		require.Equal(t, gl.ICMPv4TypeCode(v).GoString(), ICMPv4TypeCode(v).GoString())
		require.Equal(t, gl.ICMPv6TypeCode(v).GoString(), ICMPv6TypeCode(v).GoString())
		require.Equal(t, gl.CreateICMPv4TypeCode(uint8(v>>8), uint8(v)), gl.ICMPv4TypeCode(CreateICMPv4TypeCode(uint8(v>>8), uint8(v))))
		require.Equal(t, gl.CreateICMPv6TypeCode(uint8(v>>8), uint8(v)), gl.ICMPv6TypeCode(CreateICMPv6TypeCode(uint8(v>>8), uint8(v))))
	}
	for v := 0; v <= 0xff; v++ {
		require.Equal(t, gl.IPProtocol(v).String(), IPProtocol(v).String(), "protocol %d", v)
		require.Equal(t, gl.TCPOptionKind(v).String(), TCPOptionKind(v).String())
		require.Equal(t, gl.IPv4Flag(v).String(), IPv4Flag(v).String())
	}
	opts := []struct {
		kind uint8
		data []byte
	}{
		{TCPOptionKindMSS, []byte{0x05, 0xb4}},
		{TCPOptionKindMSS, []byte{0x05}},
		{TCPOptionKindTimestamps, []byte{0, 0, 0, 1, 0, 0, 0, 2}},
		{TCPOptionKindSACKPermitted, nil},
		{TCPOptionKindWindowScale, []byte{7}},
	}
	for _, o := range opts {
		g := gl.TCPOption{OptionType: gl.TCPOptionKind(o.kind), OptionLength: uint8(len(o.data) + 2), OptionData: o.data}
		l := TCPOption{OptionType: TCPOptionKind(o.kind), OptionLength: uint8(len(o.data) + 2), OptionData: o.data}
		require.Equal(t, g.String(), l.String())
	}
}

// --- decoding parity -------------------------------------------------------

// parserPair mirrors the uspfilter decoder: one DecodingLayerParser per IP
// version over the same set of layers, with IgnoreUnsupported. The structs are
// reused across packets, as uspfilter reuses pooled decoders.
type gpDecoder struct {
	eth             gl.Ethernet
	ip4             gl.IPv4
	ip6             gl.IPv6
	tcp             gl.TCP
	udp             gl.UDP
	icmp4           gl.ICMPv4
	icmp6           gl.ICMPv6
	decoded         []gopacket.LayerType
	parser4, parse6 *gopacket.DecodingLayerParser
}

type liteDecoder struct {
	eth             Ethernet
	ip4             IPv4
	ip6             IPv6
	tcp             TCP
	udp             UDP
	icmp4           ICMPv4
	icmp6           ICMPv6
	decoded         []gopacket.LayerType
	parser4, parse6 *gopacket.DecodingLayerParser
}

func newGPDecoder() *gpDecoder {
	d := &gpDecoder{}
	d.parser4 = gopacket.NewDecodingLayerParser(gl.LayerTypeIPv4, &d.eth, &d.ip4, &d.ip6, &d.icmp4, &d.icmp6, &d.tcp, &d.udp)
	d.parser4.IgnoreUnsupported = true
	d.parse6 = gopacket.NewDecodingLayerParser(gl.LayerTypeIPv6, &d.eth, &d.ip4, &d.ip6, &d.icmp4, &d.icmp6, &d.tcp, &d.udp)
	d.parse6.IgnoreUnsupported = true
	return d
}

func newLiteDecoder() *liteDecoder {
	d := &liteDecoder{}
	d.parser4 = gopacket.NewDecodingLayerParser(LayerTypeIPv4, &d.eth, &d.ip4, &d.ip6, &d.icmp4, &d.icmp6, &d.tcp, &d.udp)
	d.parser4.IgnoreUnsupported = true
	d.parse6 = gopacket.NewDecodingLayerParser(LayerTypeIPv6, &d.eth, &d.ip4, &d.ip6, &d.icmp4, &d.icmp6, &d.tcp, &d.udp)
	d.parse6.IgnoreUnsupported = true
	return d
}

func h(b []byte) string {
	if b == nil {
		return "nil"
	}
	return hex.EncodeToString(b)
}

func errStr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func descIPv4G(ip *gl.IPv4) string {
	var opts []string
	for _, o := range ip.Options {
		opts = append(opts, fmt.Sprintf("%d/%d/%s", o.OptionType, o.OptionLength, h(o.OptionData)))
	}
	return fmt.Sprintf("v%d ihl%d tos%d len%d id%d fl%d frag%d ttl%d p%d cs%d %s>%s opts[%s] pad%s c%s p%s",
		ip.Version, ip.IHL, ip.TOS, ip.Length, ip.Id, uint8(ip.Flags), ip.FragOffset, ip.TTL, uint8(ip.Protocol), ip.Checksum,
		h(ip.SrcIP), h(ip.DstIP), strings.Join(opts, ","), h(ip.Padding), h(ip.Contents), h(ip.Payload))
}

func descIPv4L(ip *IPv4) string {
	var opts []string
	for _, o := range ip.Options {
		opts = append(opts, fmt.Sprintf("%d/%d/%s", o.OptionType, o.OptionLength, h(o.OptionData)))
	}
	return fmt.Sprintf("v%d ihl%d tos%d len%d id%d fl%d frag%d ttl%d p%d cs%d %s>%s opts[%s] pad%s c%s p%s",
		ip.Version, ip.IHL, ip.TOS, ip.Length, ip.Id, uint8(ip.Flags), ip.FragOffset, ip.TTL, uint8(ip.Protocol), ip.Checksum,
		h(ip.SrcIP), h(ip.DstIP), strings.Join(opts, ","), h(ip.Padding), h(ip.Contents), h(ip.Payload))
}

func descIPv6G(ip *gl.IPv6) string {
	hbh := "none"
	if ip.HopByHop != nil {
		var opts []string
		for _, o := range ip.HopByHop.Options {
			opts = append(opts, fmt.Sprintf("%d/%d/%d/%s", o.OptionType, o.OptionLength, o.ActualLength, h(o.OptionData)))
		}
		hbh = fmt.Sprintf("nh%d hl%d al%d [%s] c%s p%s", uint8(ip.HopByHop.NextHeader), ip.HopByHop.HeaderLength,
			ip.HopByHop.ActualLength, strings.Join(opts, ","), h(ip.HopByHop.Contents), h(ip.HopByHop.Payload))
	}
	return fmt.Sprintf("v%d tc%d fl%d len%d nh%d hl%d %s>%s hbh(%s) c%s p%s",
		ip.Version, ip.TrafficClass, ip.FlowLabel, ip.Length, uint8(ip.NextHeader), ip.HopLimit,
		h(ip.SrcIP), h(ip.DstIP), hbh, h(ip.Contents), h(ip.Payload))
}

func descIPv6L(ip *IPv6) string {
	hbh := "none"
	if ip.HopByHop != nil {
		var opts []string
		for _, o := range ip.HopByHop.Options {
			opts = append(opts, fmt.Sprintf("%d/%d/%d/%s", o.OptionType, o.OptionLength, o.ActualLength, h(o.OptionData)))
		}
		hbh = fmt.Sprintf("nh%d hl%d al%d [%s] c%s p%s", uint8(ip.HopByHop.NextHeader), ip.HopByHop.HeaderLength,
			ip.HopByHop.ActualLength, strings.Join(opts, ","), h(ip.HopByHop.Contents), h(ip.HopByHop.Payload))
	}
	return fmt.Sprintf("v%d tc%d fl%d len%d nh%d hl%d %s>%s hbh(%s) c%s p%s",
		ip.Version, ip.TrafficClass, ip.FlowLabel, ip.Length, uint8(ip.NextHeader), ip.HopLimit,
		h(ip.SrcIP), h(ip.DstIP), hbh, h(ip.Contents), h(ip.Payload))
}

func descTCPG(t *gl.TCP) string {
	var opts []string
	for _, o := range t.Options {
		opts = append(opts, fmt.Sprintf("%d/%d/%s", uint8(o.OptionType), o.OptionLength, h(o.OptionData)))
	}
	return fmt.Sprintf("%d>%d seq%d ack%d off%d %v%v%v%v%v%v%v%v%v win%d cs%d urg%d opts[%s] pad%s c%s p%s",
		uint16(t.SrcPort), uint16(t.DstPort), t.Seq, t.Ack, t.DataOffset, t.FIN, t.SYN, t.RST, t.PSH, t.ACK, t.URG, t.ECE, t.CWR, t.NS,
		t.Window, t.Checksum, t.Urgent, strings.Join(opts, ","), h(t.Padding), h(t.Contents), h(t.Payload))
}

func descTCPL(t *TCP) string {
	var opts []string
	for _, o := range t.Options {
		opts = append(opts, fmt.Sprintf("%d/%d/%s", uint8(o.OptionType), o.OptionLength, h(o.OptionData)))
	}
	return fmt.Sprintf("%d>%d seq%d ack%d off%d %v%v%v%v%v%v%v%v%v win%d cs%d urg%d opts[%s] pad%s c%s p%s",
		uint16(t.SrcPort), uint16(t.DstPort), t.Seq, t.Ack, t.DataOffset, t.FIN, t.SYN, t.RST, t.PSH, t.ACK, t.URG, t.ECE, t.CWR, t.NS,
		t.Window, t.Checksum, t.Urgent, strings.Join(opts, ","), h(t.Padding), h(t.Contents), h(t.Payload))
}

func descUDPG(u *gl.UDP) string {
	return fmt.Sprintf("%d>%d len%d cs%d c%s p%s", uint16(u.SrcPort), uint16(u.DstPort), u.Length, u.Checksum, h(u.Contents), h(u.Payload))
}

func descUDPL(u *UDP) string {
	return fmt.Sprintf("%d>%d len%d cs%d c%s p%s", uint16(u.SrcPort), uint16(u.DstPort), u.Length, u.Checksum, h(u.Contents), h(u.Payload))
}

func descICMP4G(i *gl.ICMPv4) string {
	return fmt.Sprintf("tc%d cs%d id%d seq%d c%s p%s", uint16(i.TypeCode), i.Checksum, i.Id, i.Seq, h(i.Contents), h(i.Payload))
}

func descICMP4L(i *ICMPv4) string {
	return fmt.Sprintf("tc%d cs%d id%d seq%d c%s p%s", uint16(i.TypeCode), i.Checksum, i.Id, i.Seq, h(i.Contents), h(i.Payload))
}

func descICMP6G(i *gl.ICMPv6) string {
	return fmt.Sprintf("tc%d cs%d c%s p%s", uint16(i.TypeCode), i.Checksum, h(i.Contents), h(i.Payload))
}

func descICMP6L(i *ICMPv6) string {
	return fmt.Sprintf("tc%d cs%d c%s p%s", uint16(i.TypeCode), i.Checksum, h(i.Contents), h(i.Payload))
}

func descEthG(e *gl.Ethernet) string {
	return fmt.Sprintf("%s>%s t%d len%d c%s p%s", h(e.SrcMAC), h(e.DstMAC), uint16(e.EthernetType), e.Length, h(e.Contents), h(e.Payload))
}

func descEthL(e *Ethernet) string {
	return fmt.Sprintf("%s>%s t%d len%d c%s p%s", h(e.SrcMAC), h(e.DstMAC), uint16(e.EthernetType), e.Length, h(e.Contents), h(e.Payload))
}

func (d *gpDecoder) decode(data []byte) string {
	var err error
	var p *gopacket.DecodingLayerParser
	switch {
	case len(data) > 0 && data[0]>>4 == 6:
		p = d.parse6
	default:
		p = d.parser4
	}
	err = p.DecodeLayers(data, &d.decoded)
	return fmt.Sprintf("err=%s trunc=%v decoded=%v\neth %s\nip4 %s\nip6 %s\ntcp %s\nudp %s\nicmp4 %s\nicmp6 %s",
		errStr(err), p.Truncated, d.decoded, descEthG(&d.eth), descIPv4G(&d.ip4), descIPv6G(&d.ip6), descTCPG(&d.tcp),
		descUDPG(&d.udp), descICMP4G(&d.icmp4), descICMP6G(&d.icmp6))
}

func (d *liteDecoder) decode(data []byte) string {
	var err error
	var p *gopacket.DecodingLayerParser
	switch {
	case len(data) > 0 && data[0]>>4 == 6:
		p = d.parse6
	default:
		p = d.parser4
	}
	err = p.DecodeLayers(data, &d.decoded)
	return fmt.Sprintf("err=%s trunc=%v decoded=%v\neth %s\nip4 %s\nip6 %s\ntcp %s\nudp %s\nicmp4 %s\nicmp6 %s",
		errStr(err), p.Truncated, d.decoded, descEthL(&d.eth), descIPv4L(&d.ip4), descIPv6L(&d.ip6), descTCPL(&d.tcp),
		descUDPL(&d.udp), descICMP4L(&d.icmp4), descICMP6L(&d.icmp6))
}

// truncFeedback records SetTruncated calls.
type truncFeedback struct{ truncated bool }

func (f *truncFeedback) SetTruncated() { f.truncated = true }

// directDecode decodes data as each transport header directly, like
// uspfilter's decodeTransport does for first fragments.
func directDecodeG(data []byte) string {
	var sb strings.Builder
	var tcp gl.TCP
	var udp gl.UDP
	var icmp4 gl.ICMPv4
	var icmp6 gl.ICMPv6
	var eth gl.Ethernet
	for _, c := range []struct {
		name string
		l    interface {
			DecodeFromBytes([]byte, gopacket.DecodeFeedback) error
			NextLayerType() gopacket.LayerType
		}
		desc func() string
	}{
		{"tcp", &tcp, func() string { return descTCPG(&tcp) }},
		{"udp", &udp, func() string { return descUDPG(&udp) }},
		{"icmp4", &icmp4, func() string { return descICMP4G(&icmp4) }},
		{"icmp6", &icmp6, func() string { return descICMP6G(&icmp6) }},
		{"eth", &eth, func() string { return descEthG(&eth) }},
	} {
		df := &truncFeedback{}
		err := c.l.DecodeFromBytes(data, df)
		fmt.Fprintf(&sb, "%s err=%s trunc=%v %s\n", c.name, errStr(err), df.truncated, c.desc())
	}
	return sb.String()
}

func directDecodeL(data []byte) string {
	var sb strings.Builder
	var tcp TCP
	var udp UDP
	var icmp4 ICMPv4
	var icmp6 ICMPv6
	var eth Ethernet
	for _, c := range []struct {
		name string
		l    interface {
			DecodeFromBytes([]byte, gopacket.DecodeFeedback) error
			NextLayerType() gopacket.LayerType
		}
		desc func() string
	}{
		{"tcp", &tcp, func() string { return descTCPL(&tcp) }},
		{"udp", &udp, func() string { return descUDPL(&udp) }},
		{"icmp4", &icmp4, func() string { return descICMP4L(&icmp4) }},
		{"icmp6", &icmp6, func() string { return descICMP6L(&icmp6) }},
		{"eth", &eth, func() string { return descEthL(&eth) }},
	} {
		df := &truncFeedback{}
		err := c.l.DecodeFromBytes(data, df)
		fmt.Fprintf(&sb, "%s err=%s trunc=%v %s\n", c.name, errStr(err), df.truncated, c.desc())
	}
	return sb.String()
}

// newPacket decodes data with gopacket.NewPacket, the way the in-memory DNS
// service does, and describes the layers up to the first transport layer.
// gopacket decodes many more protocols (MPLS, GRE, IPv6 routing headers,
// application layers chosen by port, ...); packets that pass through one of
// those before the transport layer are skipped.
func newPacketG(data []byte) string {
	first := gopacket.Decoder(gl.LayerTypeIPv4)
	if len(data) > 0 && data[0]>>4 == 6 {
		first = gl.LayerTypeIPv6
	}
	pkt := gopacket.NewPacket(data, first, gopacket.Default)
	var sb strings.Builder
	var prev gopacket.Layer
	for _, l := range pkt.Layers() {
		if _, ok := l.(*gl.IPv6HopByHop); ok {
			if _, ok := prev.(*gl.IPv6); !ok {
				// A standalone hop-by-hop header (not right after IPv6),
				// which only gopacket decodes.
				return "skip"
			}
		}
		prev = l
		switch v := l.(type) {
		case *gl.IPv4:
			sb.WriteString("ip4 " + descIPv4G(v) + "\n")
		case *gl.IPv6:
			sb.WriteString("ip6 " + descIPv6G(v) + "\n")
		case *gl.IPv6HopByHop:
			sb.WriteString("hbh\n")
		case *gl.UDP:
			return sb.String() + "udp " + descUDPG(v) + "\n"
		case *gl.TCP:
			return sb.String() + "tcp " + descTCPG(v) + "\n"
		case *gl.ICMPv4:
			return sb.String() + "icmp4 " + descICMP4G(v) + "\n"
		case *gl.ICMPv6:
			return sb.String() + "icmp6 " + descICMP6G(v) + "\n"
		case *gopacket.DecodeFailure, *gopacket.Payload:
			// No transport layer. gopacket reports protocols it implements
			// but that fail to decode, and unknown ones, as a DecodeFailure;
			// this package reports protocols it doesn't implement as Payload.
			return sb.String() + "end\n"
		case *gopacket.Fragment:
			sb.WriteString("fragment\n")
		default:
			return "skip"
		}
	}
	return sb.String()
}

func newPacketL(data []byte) string {
	first := IPv4Decoder
	if len(data) > 0 && data[0]>>4 == 6 {
		first = IPv6Decoder
	}
	pkt := gopacket.NewPacket(data, first, gopacket.Default)
	var sb strings.Builder
	for _, l := range pkt.Layers() {
		switch v := l.(type) {
		case *IPv4:
			sb.WriteString("ip4 " + descIPv4L(v) + "\n")
		case *IPv6:
			sb.WriteString("ip6 " + descIPv6L(v) + "\n")
		case *IPv6HopByHop:
			sb.WriteString("hbh\n")
		case *UDP:
			return sb.String() + "udp " + descUDPL(v) + "\n"
		case *TCP:
			return sb.String() + "tcp " + descTCPL(v) + "\n"
		case *ICMPv4:
			return sb.String() + "icmp4 " + descICMP4L(v) + "\n"
		case *ICMPv6:
			return sb.String() + "icmp6 " + descICMP6L(v) + "\n"
		case *gopacket.DecodeFailure, *gopacket.Payload:
			return sb.String() + "end\n"
		case *gopacket.Fragment:
			sb.WriteString("fragment\n")
		default:
			return fmt.Sprintf("unexpected layer %T", l)
		}
	}
	return sb.String()
}

func serializeG(t testing.TB, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ls...))
	return append([]byte(nil), buf.Bytes()...)
}

var (
	src4 = net.IP{100, 64, 0, 1}
	dst4 = net.IP{100, 64, 0, 2}
	src6 = net.ParseIP("fd00::1")
	dst6 = net.ParseIP("fd00::2")
)

// corpus builds well-formed packets with gopacket, covering the shapes the
// firewall and the DNS service see, plus hand-made edge cases.
func corpus(t testing.TB) [][]byte {
	t.Helper()
	var out [][]byte
	payloads := [][]byte{nil, {0x42}, []byte("hello, world, a payload of some length")}
	tcpOpts := [][]gl.TCPOption{
		nil,
		{{OptionType: gl.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}}},
		{{OptionType: gl.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}}, {OptionType: gl.TCPOptionKindNop}, {OptionType: gl.TCPOptionKindWindowScale, OptionData: []byte{7}},
			{OptionType: gl.TCPOptionKindSACKPermitted}, {OptionType: gl.TCPOptionKindTimestamps, OptionData: []byte{1, 2, 3, 4, 5, 6, 7, 8}}},
		{{OptionType: gl.TCPOptionKindNop}, {OptionType: gl.TCPOptionKindEndList}},
	}
	for _, v6 := range []bool{false, true} {
		ipLayer := func(proto gl.IPProtocol) gopacket.SerializableLayer {
			if v6 {
				return &gl.IPv6{Version: 6, HopLimit: 64, NextHeader: proto, SrcIP: src6, DstIP: dst6, TrafficClass: 0xb8, FlowLabel: 0x12345}
			}
			return &gl.IPv4{Version: 4, TTL: 64, Protocol: proto, SrcIP: src4, DstIP: dst4, Id: 777, Flags: gl.IPv4DontFragment, TOS: 0x10}
		}
		for _, pl := range payloads {
			for _, opts := range tcpOpts {
				ip := ipLayer(gl.IPProtocolTCP)
				tcp := &gl.TCP{SrcPort: 51000, DstPort: 443, Seq: 1, Ack: 2, SYN: true, ACK: true, Window: 65535, Options: opts}
				require.NoError(t, tcp.SetNetworkLayerForChecksum(ip.(gopacket.NetworkLayer)))
				out = append(out, serializeG(t, ip, tcp, gopacket.Payload(pl)))
			}
			ip := ipLayer(gl.IPProtocolUDP)
			udp := &gl.UDP{SrcPort: 53000, DstPort: 53}
			require.NoError(t, udp.SetNetworkLayerForChecksum(ip.(gopacket.NetworkLayer)))
			out = append(out, serializeG(t, ip, udp, gopacket.Payload(pl)))

			if v6 {
				for _, tc := range []gl.ICMPv6TypeCode{
					gl.CreateICMPv6TypeCode(gl.ICMPv6TypeEchoRequest, 0),
					gl.CreateICMPv6TypeCode(gl.ICMPv6TypeEchoReply, 0),
					gl.CreateICMPv6TypeCode(gl.ICMPv6TypePacketTooBig, 0),
					gl.CreateICMPv6TypeCode(gl.ICMPv6TypeNeighborSolicitation, 0),
				} {
					ip := ipLayer(gl.IPProtocolICMPv6)
					icmp := &gl.ICMPv6{TypeCode: tc}
					require.NoError(t, icmp.SetNetworkLayerForChecksum(ip.(gopacket.NetworkLayer)))
					ls := []gopacket.SerializableLayer{ip, icmp}
					if tc.Type() == gl.ICMPv6TypeEchoRequest || tc.Type() == gl.ICMPv6TypeEchoReply {
						ls = append(ls, &gl.ICMPv6Echo{Identifier: 9, SeqNumber: 10})
					}
					out = append(out, serializeG(t, append(ls, gopacket.Payload(pl))...))
				}
			} else {
				for _, tc := range []gl.ICMPv4TypeCode{
					gl.CreateICMPv4TypeCode(gl.ICMPv4TypeEchoRequest, 0),
					gl.CreateICMPv4TypeCode(gl.ICMPv4TypeEchoReply, 0),
					gl.CreateICMPv4TypeCode(gl.ICMPv4TypeDestinationUnreachable, gl.ICMPv4CodePort),
				} {
					out = append(out, serializeG(t, ipLayer(gl.IPProtocolICMPv4), &gl.ICMPv4{TypeCode: tc, Id: 9, Seq: 10}, gopacket.Payload(pl)))
				}
			}
		}
	}

	// IPv4 with options (record route, padding, end of list).
	ip := &gl.IPv4{Version: 4, TTL: 64, Protocol: gl.IPProtocolUDP, SrcIP: src4, DstIP: dst4,
		Options: []gl.IPv4Option{{OptionType: 1}, {OptionType: 7, OptionLength: 7, OptionData: []byte{4, 0, 0, 0, 0}}, {OptionType: 0}}}
	udp := &gl.UDP{SrcPort: 1, DstPort: 2}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	out = append(out, serializeG(t, ip, udp, gopacket.Payload("x")))

	// IPv4 fragments: first fragment (MF), middle and last (offset).
	for _, frag := range []struct {
		flags gl.IPv4Flag
		off   uint16
	}{{gl.IPv4MoreFragments, 0}, {gl.IPv4MoreFragments, 3}, {0, 5}} {
		ip := &gl.IPv4{Version: 4, TTL: 64, Protocol: gl.IPProtocolTCP, SrcIP: src4, DstIP: dst4, Flags: frag.flags, FragOffset: frag.off, Id: 4242}
		tcp := &gl.TCP{SrcPort: 1000, DstPort: 22, SYN: true}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		out = append(out, serializeG(t, ip, tcp, gopacket.Payload(make([]byte, 24))))
	}

	// IPv4-in-IPv4, IPv6-in-IPv4 and IPv4-in-IPv6.
	{
		inner := &gl.IPv4{Version: 4, TTL: 64, Protocol: gl.IPProtocolUDP, SrcIP: src4, DstIP: dst4}
		iu := &gl.UDP{SrcPort: 7, DstPort: 8}
		require.NoError(t, iu.SetNetworkLayerForChecksum(inner))
		in4 := serializeG(t, inner, iu, gopacket.Payload("in"))
		inner6 := &gl.IPv6{Version: 6, HopLimit: 1, NextHeader: gl.IPProtocolTCP, SrcIP: src6, DstIP: dst6}
		it := &gl.TCP{SrcPort: 7, DstPort: 8, RST: true}
		require.NoError(t, it.SetNetworkLayerForChecksum(inner6))
		in6 := serializeG(t, inner6, it)
		for _, proto := range []gl.IPProtocol{gl.IPProtocolIPv4, gl.IPProtocolIPIP} {
			out = append(out, serializeG(t, &gl.IPv4{Version: 4, TTL: 64, Protocol: proto, SrcIP: src4, DstIP: dst4}, gopacket.Payload(in4)))
		}
		out = append(out, serializeG(t, &gl.IPv4{Version: 4, TTL: 64, Protocol: gl.IPProtocolIPv6, SrcIP: src4, DstIP: dst4}, gopacket.Payload(in6)))
		out = append(out, serializeG(t, &gl.IPv6{Version: 6, HopLimit: 64, NextHeader: gl.IPProtocolIPv4, SrcIP: src6, DstIP: dst6}, gopacket.Payload(in4)))
	}

	// Protocols the decoders don't implement.
	for _, proto := range []gl.IPProtocol{gl.IPProtocolSCTP, gl.IPProtocolGRE, gl.IPProtocolESP, gl.IPProtocolNoNextHeader, gl.IPProtocolIGMP, 250} {
		out = append(out, serializeG(t, &gl.IPv4{Version: 4, TTL: 64, Protocol: proto, SrcIP: src4, DstIP: dst4}, gopacket.Payload(make([]byte, 16))))
		out = append(out, serializeG(t, &gl.IPv6{Version: 6, HopLimit: 64, NextHeader: proto, SrcIP: src6, DstIP: dst6}, gopacket.Payload(make([]byte, 16))))
	}

	// IPv6 fragment extension header in front of UDP.
	{
		ip6 := &gl.IPv6{Version: 6, HopLimit: 64, NextHeader: gl.IPProtocolUDP, SrcIP: src6, DstIP: dst6}
		u := &gl.UDP{SrcPort: 5, DstPort: 53}
		require.NoError(t, u.SetNetworkLayerForChecksum(ip6))
		l4 := serializeG(t, u, gopacket.Payload("frag"))
		fragHdr := append([]byte{byte(gl.IPProtocolUDP), 0, 0, 1, 0, 0, 0, 99}, l4...)
		out = append(out, serializeG(t, &gl.IPv6{Version: 6, HopLimit: 64, NextHeader: gl.IPProtocolIPv6Fragment, SrcIP: src6, DstIP: dst6}, gopacket.Payload(fragHdr)))
	}

	// IPv6 hop-by-hop (router alert, padding) in front of ICMPv6 and UDP.
	{
		icmp := []byte{143, 0, 0, 0, 0, 0, 0, 1}
		for _, next := range []byte{byte(gl.IPProtocolICMPv6), byte(gl.IPProtocolUDP)} {
			hbh := []byte{next, 0, 5, 2, 0, 0, 1, 0} // router alert + PadN
			out = append(out, serializeG(t, &gl.IPv6{Version: 6, HopLimit: 1, NextHeader: gl.IPProtocolIPv6HopByHop, SrcIP: src6, DstIP: dst6},
				gopacket.Payload(append(hbh, icmp...))))
			hbhPad1 := []byte{next, 0, 0, 0, 0, 0, 0, 0} // Pad1 x6
			out = append(out, serializeG(t, &gl.IPv6{Version: 6, HopLimit: 1, NextHeader: gl.IPProtocolIPv6HopByHop, SrcIP: src6, DstIP: dst6},
				gopacket.Payload(append(hbhPad1, icmp...))))
		}
		// Jumbogram option with a zero IPv6 length, and with a non-zero one.
		jumbo := []byte{byte(gl.IPProtocolUDP), 0, 0xC2, 4, 0, 1, 0, 0}
		p := serializeG(t, &gl.IPv6{Version: 6, HopLimit: 1, NextHeader: gl.IPProtocolIPv6HopByHop, SrcIP: src6, DstIP: dst6},
			gopacket.Payload(append(jumbo, make([]byte, 16)...)))
		out = append(out, p)
		zero := append([]byte(nil), p...)
		zero[4], zero[5] = 0, 0
		out = append(out, zero)
	}

	// TSO-style IPv4 with a zero total length.
	{
		ip := &gl.IPv4{Version: 4, TTL: 64, Protocol: gl.IPProtocolUDP, SrcIP: src4, DstIP: dst4}
		u := &gl.UDP{SrcPort: 1, DstPort: 2}
		require.NoError(t, u.SetNetworkLayerForChecksum(ip))
		p := serializeG(t, ip, u, gopacket.Payload("tso"))
		p[2], p[3] = 0, 0
		out = append(out, p)
	}
	return out
}

// mutations returns data, every prefix of it, copies with each byte set to a
// few interesting values, and a copy with trailing garbage.
func mutations(data []byte) [][]byte {
	out := [][]byte{data, append(append([]byte(nil), data...), 0xde, 0xad, 0xbe, 0xef)}
	for i := 0; i < len(data); i++ {
		out = append(out, data[:i])
	}
	for i := 0; i < len(data) && i < 80; i++ {
		for _, v := range []byte{0x00, 0x01, 0x02, 0x04, 0x05, 0x0f, 0x45, 0x60, 0x80, 0xff, data[i] ^ 0x0f, data[i] ^ 0xf0} {
			m := append([]byte(nil), data...)
			m[i] = v
			out = append(out, m)
		}
	}
	return out
}

func checkDecodeParity(t *testing.T, gd *gpDecoder, ld *liteDecoder, data []byte) {
	t.Helper()
	// The parsers may keep references into data; give each its own copy.
	g := gd.decode(append([]byte(nil), data...))
	l := ld.decode(append([]byte(nil), data...))
	if g != l {
		t.Fatalf("parser mismatch for %x\ngopacket: %s\nlite:     %s", data, g, l)
	}
	if g, l := directDecodeG(data), directDecodeL(data); g != l {
		t.Fatalf("direct decode mismatch for %x\ngopacket: %s\nlite:     %s", data, g, l)
	}
	if g, l := newPacketG(data), newPacketL(data); g != "skip" && g != l {
		t.Fatalf("NewPacket mismatch for %x\ngopacket: %s\nlite:     %s", data, g, l)
	}
}

func TestDecodeParityCorpus(t *testing.T) {
	gd, ld := newGPDecoder(), newLiteDecoder()
	n := 0
	for _, p := range corpus(t) {
		for _, m := range mutations(p) {
			checkDecodeParity(t, gd, ld, m)
			n++
		}
	}
	t.Logf("compared %d packets", n)
}

func TestDecodeParityRandom(t *testing.T) {
	gd, ld := newGPDecoder(), newLiteDecoder()
	rng := rand.New(rand.NewSource(19))
	for i := 0; i < 200000; i++ {
		b := make([]byte, rng.Intn(96))
		rng.Read(b)
		if len(b) > 0 {
			// Mostly valid-looking version/IHL nibbles, so decoding gets past the first checks.
			switch rng.Intn(4) {
			case 0:
				b[0] = 0x45
			case 1:
				b[0] = 0x40 | byte(rng.Intn(16))
			case 2:
				b[0] = 0x60 | byte(rng.Intn(16))
			}
		}
		if len(b) > 9 && b[0]>>4 == 4 && rng.Intn(2) == 0 {
			b[9] = []byte{1, 4, 6, 17, 41, 58, 94}[rng.Intn(7)]
			b[2], b[3] = 0, byte(len(b))
			b[6] &= 0x40 // mostly unfragmented
		}
		if len(b) > 6 && b[0]>>4 == 6 && rng.Intn(2) == 0 {
			b[6] = []byte{0, 1, 4, 6, 17, 41, 44, 58}[rng.Intn(8)]
			if len(b) >= 40 {
				b[4], b[5] = 0, byte(len(b)-40)
			}
		}
		checkDecodeParity(t, gd, ld, b)
	}
}

func FuzzDecodeParity(f *testing.F) {
	for _, p := range corpus(f) {
		f.Add(p)
	}
	gd, ld := newGPDecoder(), newLiteDecoder()
	f.Fuzz(func(t *testing.T, data []byte) {
		checkDecodeParity(t, gd, ld, data)
	})
}

// --- serialization parity --------------------------------------------------

func serializeL(t *testing.T, ls ...gopacket.SerializableLayer) ([]byte, error) {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ls...)
	return append([]byte(nil), buf.Bytes()...), err
}

// TestSerializeParity builds the packets uspfilter's packet tracer builds,
// with both implementations.
func TestSerializeParity(t *testing.T) {
	type flags struct{ syn, ack, fin, rst, psh, urg bool }
	for _, v6 := range []bool{false, true} {
		for _, proto := range []string{"tcp", "udp", "icmp"} {
			for _, payloadSize := range []int{0, 1, 33} {
				for _, icmpType := range []uint8{0, 3, 8, 128, 129, 1, 2} {
					for _, fl := range []flags{{syn: true}, {syn: true, ack: true}, {fin: true, ack: true}, {rst: true}, {psh: true, ack: true, urg: true}} {
						name := fmt.Sprintf("v6=%v/%s/payload=%d/icmp=%d/%+v", v6, proto, payloadSize, icmpType, fl)
						var gls, lls []gopacket.SerializableLayer

						var gpNet gopacket.NetworkLayer
						var lNet gopacket.NetworkLayer
						if v6 {
							nh := map[string]uint8{"tcp": 6, "udp": 17, "icmp": 58}[proto]
							g := &gl.IPv6{Version: 6, HopLimit: 64, NextHeader: gl.IPProtocol(nh), SrcIP: src6, DstIP: dst6}
							l := &IPv6{Version: 6, HopLimit: 64, NextHeader: IPProtocol(nh), SrcIP: src6, DstIP: dst6}
							gls, lls, gpNet, lNet = append(gls, g), append(lls, l), g, l
						} else {
							nh := map[string]uint8{"tcp": 6, "udp": 17, "icmp": 1}[proto]
							g := &gl.IPv4{Version: 4, TTL: 64, Protocol: gl.IPProtocol(nh), SrcIP: src4.To16(), DstIP: dst4}
							l := &IPv4{Version: 4, TTL: 64, Protocol: IPProtocol(nh), SrcIP: src4.To16(), DstIP: dst4}
							gls, lls, gpNet, lNet = append(gls, g), append(lls, l), g, l
						}
						switch proto {
						case "tcp":
							g := &gl.TCP{SrcPort: 1234, DstPort: 443, Window: 65535, SYN: fl.syn, ACK: fl.ack, FIN: fl.fin, RST: fl.rst, PSH: fl.psh, URG: fl.urg,
								Options: []gl.TCPOption{{OptionType: gl.TCPOptionKindMSS, OptionData: []byte{5, 0xb4}}, {OptionType: gl.TCPOptionKindNop}}}
							l := &TCP{SrcPort: 1234, DstPort: 443, Window: 65535, SYN: fl.syn, ACK: fl.ack, FIN: fl.fin, RST: fl.rst, PSH: fl.psh, URG: fl.urg,
								Options: []TCPOption{{OptionType: TCPOptionKindMSS, OptionData: []byte{5, 0xb4}}, {OptionType: TCPOptionKindNop}}}
							require.NoError(t, g.SetNetworkLayerForChecksum(gpNet))
							require.NoError(t, l.SetNetworkLayerForChecksum(lNet))
							gls, lls = append(gls, g), append(lls, l)
						case "udp":
							g := &gl.UDP{SrcPort: 1234, DstPort: 53}
							l := &UDP{SrcPort: 1234, DstPort: 53}
							require.NoError(t, g.SetNetworkLayerForChecksum(gpNet))
							require.NoError(t, l.SetNetworkLayerForChecksum(lNet))
							gls, lls = append(gls, g), append(lls, l)
						case "icmp":
							if v6 {
								g := &gl.ICMPv6{TypeCode: gl.CreateICMPv6TypeCode(icmpType, 0)}
								l := &ICMPv6{TypeCode: CreateICMPv6TypeCode(icmpType, 0)}
								require.NoError(t, g.SetNetworkLayerForChecksum(gpNet))
								require.NoError(t, l.SetNetworkLayerForChecksum(lNet))
								gls, lls = append(gls, g), append(lls, l)
								if icmpType == ICMPv6TypeEchoRequest || icmpType == ICMPv6TypeEchoReply {
									gls, lls = append(gls, &gl.ICMPv6Echo{Identifier: 1, SeqNumber: 1}), append(lls, &ICMPv6Echo{Identifier: 1, SeqNumber: 1})
								}
							} else {
								gls = append(gls, &gl.ICMPv4{TypeCode: gl.CreateICMPv4TypeCode(icmpType, 3), Id: 1, Seq: 1})
								lls = append(lls, &ICMPv4{TypeCode: CreateICMPv4TypeCode(icmpType, 3), Id: 1, Seq: 1})
							}
						}
						if payloadSize > 0 {
							pl := make([]byte, payloadSize)
							for i := range pl {
								pl[i] = byte(i * 7)
							}
							gls, lls = append(gls, gopacket.Payload(pl)), append(lls, gopacket.Payload(pl))
						}
						gb := serializeG(t, gls...)
						lb, err := serializeL(t, lls...)
						require.NoError(t, err, name)
						require.Equal(t, gb, lb, name)
					}
				}
			}
		}
	}
}

func TestSerializeErrorsMatch(t *testing.T) {
	// A transport checksum without a network layer, and bad addresses.
	gerr := gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{ComputeChecksums: true}, &gl.UDP{})
	lerr := gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{ComputeChecksums: true}, &UDP{})
	require.Error(t, lerr)
	require.Equal(t, gerr.Error(), lerr.Error())

	gerr = gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{}, &gl.IPv4{SrcIP: src6, DstIP: dst4})
	lerr = gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{}, &IPv4{SrcIP: src6, DstIP: dst4})
	require.Error(t, lerr)
	require.Equal(t, gerr.Error(), lerr.Error())

	gerr = gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{}, &gl.IPv6{SrcIP: src4.To4(), DstIP: dst6})
	lerr = gopacket.SerializeLayers(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{}, &IPv6{SrcIP: src4.To4(), DstIP: dst6})
	require.Error(t, lerr)
	require.Equal(t, gerr.Error(), lerr.Error())

	require.Error(t, (&UDP{}).SetNetworkLayerForChecksum(&fakeNetworkLayer{}))
}

type fakeNetworkLayer struct{ BaseLayer }

func (f *fakeNetworkLayer) LayerType() gopacket.LayerType { return gopacket.LayerTypePayload }
func (f *fakeNetworkLayer) NetworkFlow() gopacket.Flow    { return gopacket.Flow{} }

// TestDNSResponseParity replays the in-memory DNS service's response path:
// decode the query with NewPacket, swap addresses and ports, and serialize the
// answer with a fresh checksum.
func TestDNSResponseParity(t *testing.T) {
	for _, p := range corpus(t) {
		gpkt := gopacket.NewPacket(p, gopacket.Decoder(map[bool]gopacket.LayerType{false: gl.LayerTypeIPv4, true: gl.LayerTypeIPv6}[p[0]>>4 == 6]), gopacket.Default)
		lpkt := gopacket.NewPacket(p, map[bool]gopacket.Decoder{false: IPv4Decoder, true: IPv6Decoder}[p[0]>>4 == 6], gopacket.Default)
		gu, ok := gpkt.Layer(gl.LayerTypeUDP).(*gl.UDP)
		if !ok {
			require.Nil(t, lpkt.Layer(LayerTypeUDP))
			continue
		}
		lu := lpkt.Layer(LayerTypeUDP).(*UDP)
		gu.SrcPort, gu.DstPort = gu.DstPort, gu.SrcPort
		lu.SrcPort, lu.DstPort = lu.DstPort, lu.SrcPort

		var gip, lip gopacket.SerializableLayer
		if l := gpkt.Layer(gl.LayerTypeIPv4); l != nil {
			g := l.(*gl.IPv4)
			g.SrcIP, g.DstIP = g.DstIP, g.SrcIP
			gip = g
			lv := lpkt.Layer(LayerTypeIPv4).(*IPv4)
			lv.SrcIP, lv.DstIP = lv.DstIP, lv.SrcIP
			lip = lv
		} else {
			g := gpkt.Layer(gl.LayerTypeIPv6).(*gl.IPv6)
			g.SrcIP, g.DstIP = g.DstIP, g.SrcIP
			gip = g
			lv := lpkt.Layer(LayerTypeIPv6).(*IPv6)
			lv.SrcIP, lv.DstIP = lv.DstIP, lv.SrcIP
			lip = lv
		}
		require.NoError(t, gu.SetNetworkLayerForChecksum(gip.(gopacket.NetworkLayer)))
		require.NoError(t, lu.SetNetworkLayerForChecksum(lip.(gopacket.NetworkLayer)))
		answer := gopacket.Payload("answer")
		gbuf := gopacket.NewSerializeBuffer()
		gerr := gopacket.SerializeLayers(gbuf, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, gip, gu, answer)
		lb, lerr := serializeL(t, lip, lu, answer)
		if gerr != nil {
			// gopacket serializes hop-by-hop headers and jumbograms; this package doesn't.
			require.Error(t, lerr)
			continue
		}
		if lerr != nil {
			require.NotNil(t, lip.(*IPv6).HopByHop, "only hop-by-hop serialization may fail: %v", lerr)
			continue
		}
		require.Equal(t, gbuf.Bytes(), lb, "%x", p)
	}
}
