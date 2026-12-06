package layers

// These tests run against whichever implementation the build tags select, so
// they pin the behaviour the firewall and DNS code rely on for both.

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

// onesComplementSum verifies an Internet checksum: summing all 16-bit words,
// checksum included, gives 0xffff.
func onesComplementSum(chunks ...[]byte) uint16 {
	var sum uint32
	var buf []byte
	for _, c := range chunks {
		buf = append(buf, c...)
	}
	if len(buf)%2 == 1 {
		buf = append(buf, 0)
	}
	for i := 0; i < len(buf); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(buf[i:]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return uint16(sum)
}

func newParser(first gopacket.LayerType, ip4 *IPv4, ip6 *IPv6, tcp *TCP, udp *UDP, icmp4 *ICMPv4, icmp6 *ICMPv6) *gopacket.DecodingLayerParser {
	p := gopacket.NewDecodingLayerParser(first, ip4, ip6, tcp, udp, icmp4, icmp6)
	p.IgnoreUnsupported = true
	return p
}

func TestDecodeIPv4TCPWithOptions(t *testing.T) {
	pkt := []byte{
		0x45, 0x00, 0x00, 0x30, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
		10, 0, 0, 1, 10, 0, 0, 2,
		0xc3, 0x50, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x70, 0x02, 0xff, 0xff, 0, 0, 0, 0,
		0x02, 0x04, 0x05, 0xb4, // MSS 1460
		0x01, 0x01, 0x04, 0x02, // NOP NOP SACK-permitted
	}
	var ip4 IPv4
	var ip6 IPv6
	var tcp TCP
	var udp UDP
	var icmp4 ICMPv4
	var icmp6 ICMPv6
	var decoded []gopacket.LayerType
	p := newParser(LayerTypeIPv4, &ip4, &ip6, &tcp, &udp, &icmp4, &icmp6)
	require.NoError(t, p.DecodeLayers(pkt, &decoded))
	require.Equal(t, []gopacket.LayerType{LayerTypeIPv4, LayerTypeTCP}, decoded)

	require.Equal(t, IPProtocolTCP, ip4.Protocol)
	require.Equal(t, uint8(5), ip4.IHL)
	require.Equal(t, uint16(0x1234), ip4.Id)
	require.Equal(t, IPv4DontFragment, ip4.Flags)
	require.Equal(t, net.IP{10, 0, 0, 1}, ip4.SrcIP)
	require.Equal(t, net.IP{10, 0, 0, 2}, ip4.DstIP)

	require.Equal(t, TCPPort(50000), tcp.SrcPort)
	require.Equal(t, TCPPort(443), tcp.DstPort)
	require.True(t, tcp.SYN)
	require.False(t, tcp.ACK)
	require.Len(t, tcp.Options, 4)
	require.Equal(t, uint8(TCPOptionKindMSS), uint8(tcp.Options[0].OptionType))
	require.Equal(t, uint16(1460), binary.BigEndian.Uint16(tcp.Options[0].OptionData))
	require.Equal(t, uint8(TCPOptionKindNop), uint8(tcp.Options[1].OptionType))
	require.Equal(t, uint8(TCPOptionKindSACKPermitted), uint8(tcp.Options[3].OptionType))
	require.Empty(t, tcp.Payload)
}

func TestDecodeErrorsAndTruncation(t *testing.T) {
	var ip4 IPv4
	var ip6 IPv6
	var tcp TCP
	var udp UDP
	var icmp4 ICMPv4
	var icmp6 ICMPv6
	var decoded []gopacket.LayerType
	p := newParser(LayerTypeIPv4, &ip4, &ip6, &tcp, &udp, &icmp4, &icmp6)

	// Shorter than an IPv4 header.
	require.Error(t, p.DecodeLayers([]byte{0x45, 0, 0}, &decoded))
	require.True(t, p.Truncated)

	// IHL below 5.
	bad := make([]byte, 20)
	bad[0] = 0x44
	bad[3] = 20
	require.Error(t, p.DecodeLayers(bad, &decoded))

	// The total length says 40 bytes but only the 28 of the IP and UDP
	// headers arrived: decoded, but flagged as truncated.
	short := []byte{
		0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
		0x30, 0x39, 0x00, 0x35, 0, 20, 0, 0,
	}
	require.NoError(t, p.DecodeLayers(short, &decoded))
	require.True(t, p.Truncated)
	require.Equal(t, []gopacket.LayerType{LayerTypeIPv4, LayerTypeUDP}, decoded)
	require.Equal(t, UDPPort(53), udp.DstPort)

	// TCP data offset below 5.
	badTCP := []byte{
		0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
		0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x02, 0, 0, 0, 0, 0, 0,
	}
	require.Error(t, p.DecodeLayers(badTCP, &decoded))

	// A TCP option running past the header.
	badOpt := []byte{
		0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
		0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0x02, 0, 0, 0, 0, 0, 0,
		0x02, 0x08, 0x05, 0xb4,
	}
	require.Error(t, p.DecodeLayers(badOpt, &decoded))
}

func TestDecodeIPv4Fragments(t *testing.T) {
	var ip4 IPv4
	var ip6 IPv6
	var tcp TCP
	var udp UDP
	var icmp4 ICMPv4
	var icmp6 ICMPv6
	var decoded []gopacket.LayerType
	p := newParser(LayerTypeIPv4, &ip4, &ip6, &tcp, &udp, &icmp4, &icmp6)

	// First fragment: MF set, offset 0. The transport header is not decoded.
	first := []byte{
		0x45, 0, 0, 48, 0, 7, 0x20, 0x00, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
		0x30, 0x39, 0x00, 0x35, 0, 100, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	}
	require.NoError(t, p.DecodeLayers(first, &decoded))
	require.Equal(t, []gopacket.LayerType{LayerTypeIPv4}, decoded)
	require.Equal(t, IPv4MoreFragments, ip4.Flags&IPv4MoreFragments)
	require.Equal(t, gopacket.LayerTypeFragment, ip4.NextLayerType())

	// The transport header can still be decoded from the payload directly.
	require.NoError(t, udp.DecodeFromBytes(ip4.Payload, gopacket.NilDecodeFeedback))
	require.Equal(t, UDPPort(53), udp.DstPort)

	// Later fragment: offset set.
	later := append([]byte(nil), first...)
	later[6], later[7] = 0x00, 0x03
	require.NoError(t, p.DecodeLayers(later, &decoded))
	require.Equal(t, []gopacket.LayerType{LayerTypeIPv4}, decoded)
	require.Equal(t, uint16(3), ip4.FragOffset)
}

func TestDecodeIPv6HopByHopAndFragment(t *testing.T) {
	src := net.ParseIP("fd00::1")
	dst := net.ParseIP("fd00::2")
	hdr := func(next byte, payload []byte) []byte {
		b := make([]byte, 40, 40+len(payload))
		b[0] = 0x60
		binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
		b[6] = next
		b[7] = 64
		copy(b[8:], src)
		copy(b[24:], dst)
		return append(b, payload...)
	}
	udp := []byte{0x30, 0x39, 0x00, 0x35, 0, 9, 0, 0, 'x'}

	var ip4 IPv4
	var ip6 IPv6
	var tcp TCP
	var u UDP
	var icmp4 ICMPv4
	var icmp6 ICMPv6
	var decoded []gopacket.LayerType
	p := newParser(LayerTypeIPv6, &ip4, &ip6, &tcp, &u, &icmp4, &icmp6)

	// Hop-by-hop (router alert + PadN) is consumed as part of the IPv6 layer.
	hbh := append([]byte{byte(IPProtocolUDP), 0, 5, 2, 0, 0, 1, 0}, udp...)
	require.NoError(t, p.DecodeLayers(hdr(byte(IPProtocolIPv6HopByHop), hbh), &decoded))
	require.Equal(t, []gopacket.LayerType{LayerTypeIPv6, LayerTypeUDP}, decoded)
	require.NotNil(t, ip6.HopByHop)
	require.Equal(t, IPProtocolUDP, ip6.HopByHop.NextHeader)
	require.Equal(t, []byte{'x'}, u.Payload)

	// A fragment header stops decoding after IPv6.
	frag := append([]byte{byte(IPProtocolUDP), 0, 0, 1, 0, 0, 0, 9}, udp...)
	require.NoError(t, p.DecodeLayers(hdr(byte(IPProtocolIPv6Fragment), frag), &decoded))
	require.Equal(t, []gopacket.LayerType{LayerTypeIPv6}, decoded)
	require.Equal(t, IPProtocolIPv6Fragment, ip6.NextHeader)
	require.Nil(t, ip6.HopByHop)
}

func TestSerializeChecksums(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		var ip gopacket.NetworkLayer
		var pseudo []byte
		if v6 {
			ip6 := &IPv6{Version: 6, HopLimit: 64, NextHeader: IPProtocolUDP, SrcIP: net.ParseIP("fd00::1"), DstIP: net.ParseIP("fd00::2")}
			ip = ip6
			pseudo = append(append([]byte(nil), ip6.SrcIP...), ip6.DstIP...)
		} else {
			ip4 := &IPv4{Version: 4, TTL: 64, Protocol: IPProtocolUDP, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2}}
			ip = ip4
			pseudo = []byte{10, 0, 0, 1, 10, 0, 0, 2}
		}
		udp := &UDP{SrcPort: 53, DstPort: 40000}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))

		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
		require.NoError(t, gopacket.SerializeLayers(buf, opts, ip.(gopacket.SerializableLayer), udp, gopacket.Payload("odd")))
		b := buf.Bytes()

		hdrLen := 20
		if v6 {
			hdrLen = 40
			require.Equal(t, uint16(11), binary.BigEndian.Uint16(b[4:]))
		} else {
			require.Equal(t, uint16(31), binary.BigEndian.Uint16(b[2:]))
			require.Equal(t, uint16(0xffff), onesComplementSum(b[:20]), "IPv4 header checksum")
		}
		l4 := b[hdrLen:]
		require.Equal(t, uint16(11), binary.BigEndian.Uint16(l4[4:]))
		pseudo = append(pseudo, 0, byte(IPProtocolUDP), 0, byte(len(l4)))
		require.Equal(t, uint16(0xffff), onesComplementSum(pseudo, l4), "UDP checksum")

		// The packet decodes back through the in-memory DNS decoders.
		first := IPv4Decoder
		if v6 {
			first = IPv6Decoder
		}
		pkt := gopacket.NewPacket(b, first, gopacket.Default)
		l := pkt.Layer(LayerTypeUDP)
		require.NotNil(t, l)
		require.Equal(t, UDPPort(40000), l.(*UDP).DstPort)
		require.Equal(t, []byte("odd"), l.(*UDP).Payload)
	}
}

func TestICMPTypeCodes(t *testing.T) {
	tc := CreateICMPv4TypeCode(ICMPv4TypeDestinationUnreachable, ICMPv4CodePort)
	require.Equal(t, uint8(3), tc.Type())
	require.Equal(t, uint8(3), tc.Code())
	require.Equal(t, "DestinationUnreachable(Port)", tc.String())
	require.Equal(t, "EchoRequest", CreateICMPv4TypeCode(ICMPv4TypeEchoRequest, 0).String())
	require.Equal(t, "EchoRequest(Code: 1)", CreateICMPv4TypeCode(ICMPv4TypeEchoRequest, 1).String())
	require.Equal(t, "200(1)", CreateICMPv4TypeCode(200, 1).String())
	require.Equal(t, "PacketTooBig", CreateICMPv6TypeCode(ICMPv6TypePacketTooBig, 0).String())
	require.Equal(t, "TimeExceeded(HopLimitExceeded)", CreateICMPv6TypeCode(ICMPv6TypeTimeExceeded, 0).String())
}
