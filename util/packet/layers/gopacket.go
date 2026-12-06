//go:build !nb_omit_gopacket

package layers

import (
	"github.com/google/gopacket"
	gl "github.com/google/gopacket/layers"
)

// Layer types.
var (
	LayerTypeEthernet     = gl.LayerTypeEthernet
	LayerTypeIPv4         = gl.LayerTypeIPv4
	LayerTypeIPv6         = gl.LayerTypeIPv6
	LayerTypeIPv6HopByHop = gl.LayerTypeIPv6HopByHop
	LayerTypeTCP          = gl.LayerTypeTCP
	LayerTypeUDP          = gl.LayerTypeUDP
	LayerTypeICMPv4       = gl.LayerTypeICMPv4
	LayerTypeICMPv6       = gl.LayerTypeICMPv6
	LayerTypeICMPv6Echo   = gl.LayerTypeICMPv6Echo
)

// IPv4Decoder and IPv6Decoder decode a raw IPv4 or IPv6 packet with
// gopacket.NewPacket.
var (
	IPv4Decoder gopacket.Decoder = gl.LayerTypeIPv4
	IPv6Decoder gopacket.Decoder = gl.LayerTypeIPv6
)

type (
	BaseLayer          = gl.BaseLayer
	Ethernet           = gl.Ethernet
	EthernetType       = gl.EthernetType
	IPProtocol         = gl.IPProtocol
	IPv4               = gl.IPv4
	IPv4Flag           = gl.IPv4Flag
	IPv4Option         = gl.IPv4Option
	IPv6               = gl.IPv6
	IPv6HopByHop       = gl.IPv6HopByHop
	IPv6HopByHopOption = gl.IPv6HopByHopOption
	TCP                = gl.TCP
	TCPOption          = gl.TCPOption
	TCPOptionKind      = gl.TCPOptionKind
	TCPPort            = gl.TCPPort
	UDP                = gl.UDP
	UDPPort            = gl.UDPPort
	ICMPv4             = gl.ICMPv4
	ICMPv4TypeCode     = gl.ICMPv4TypeCode
	ICMPv6             = gl.ICMPv6
	ICMPv6TypeCode     = gl.ICMPv6TypeCode
	ICMPv6Echo         = gl.ICMPv6Echo
)

// CreateICMPv4TypeCode builds an ICMPv4TypeCode from the type and code values.
func CreateICMPv4TypeCode(typ uint8, code uint8) ICMPv4TypeCode {
	return gl.CreateICMPv4TypeCode(typ, code)
}

// CreateICMPv6TypeCode builds an ICMPv6TypeCode from the type and code values.
func CreateICMPv6TypeCode(typ uint8, code uint8) ICMPv6TypeCode {
	return gl.CreateICMPv6TypeCode(typ, code)
}

const (
	EthernetTypeLLC  = gl.EthernetTypeLLC
	EthernetTypeIPv4 = gl.EthernetTypeIPv4
	EthernetTypeIPv6 = gl.EthernetTypeIPv6
)

const (
	IPProtocolIPv6HopByHop    = gl.IPProtocolIPv6HopByHop
	IPProtocolICMPv4          = gl.IPProtocolICMPv4
	IPProtocolIGMP            = gl.IPProtocolIGMP
	IPProtocolIPv4            = gl.IPProtocolIPv4
	IPProtocolTCP             = gl.IPProtocolTCP
	IPProtocolUDP             = gl.IPProtocolUDP
	IPProtocolRUDP            = gl.IPProtocolRUDP
	IPProtocolIPv6            = gl.IPProtocolIPv6
	IPProtocolIPv6Routing     = gl.IPProtocolIPv6Routing
	IPProtocolIPv6Fragment    = gl.IPProtocolIPv6Fragment
	IPProtocolGRE             = gl.IPProtocolGRE
	IPProtocolESP             = gl.IPProtocolESP
	IPProtocolAH              = gl.IPProtocolAH
	IPProtocolICMPv6          = gl.IPProtocolICMPv6
	IPProtocolNoNextHeader    = gl.IPProtocolNoNextHeader
	IPProtocolIPv6Destination = gl.IPProtocolIPv6Destination
	IPProtocolOSPF            = gl.IPProtocolOSPF
	IPProtocolIPIP            = gl.IPProtocolIPIP
	IPProtocolEtherIP         = gl.IPProtocolEtherIP
	IPProtocolVRRP            = gl.IPProtocolVRRP
	IPProtocolSCTP            = gl.IPProtocolSCTP
	IPProtocolUDPLite         = gl.IPProtocolUDPLite
	IPProtocolMPLSInIP        = gl.IPProtocolMPLSInIP
)

const (
	IPv4EvilBit       = gl.IPv4EvilBit
	IPv4DontFragment  = gl.IPv4DontFragment
	IPv4MoreFragments = gl.IPv4MoreFragments
)

const IPv6HopByHopOptionJumbogram = gl.IPv6HopByHopOptionJumbogram

const (
	TCPOptionKindEndList                         = gl.TCPOptionKindEndList
	TCPOptionKindNop                             = gl.TCPOptionKindNop
	TCPOptionKindMSS                             = gl.TCPOptionKindMSS
	TCPOptionKindWindowScale                     = gl.TCPOptionKindWindowScale
	TCPOptionKindSACKPermitted                   = gl.TCPOptionKindSACKPermitted
	TCPOptionKindSACK                            = gl.TCPOptionKindSACK
	TCPOptionKindEcho                            = gl.TCPOptionKindEcho
	TCPOptionKindEchoReply                       = gl.TCPOptionKindEchoReply
	TCPOptionKindTimestamps                      = gl.TCPOptionKindTimestamps
	TCPOptionKindPartialOrderConnectionPermitted = gl.TCPOptionKindPartialOrderConnectionPermitted
	TCPOptionKindPartialOrderServiceProfile      = gl.TCPOptionKindPartialOrderServiceProfile
	TCPOptionKindCC                              = gl.TCPOptionKindCC
	TCPOptionKindCCNew                           = gl.TCPOptionKindCCNew
	TCPOptionKindCCEcho                          = gl.TCPOptionKindCCEcho
	TCPOptionKindAltChecksum                     = gl.TCPOptionKindAltChecksum
	TCPOptionKindAltChecksumData                 = gl.TCPOptionKindAltChecksumData
)

const (
	ICMPv4TypeEchoReply              = gl.ICMPv4TypeEchoReply
	ICMPv4TypeDestinationUnreachable = gl.ICMPv4TypeDestinationUnreachable
	ICMPv4TypeSourceQuench           = gl.ICMPv4TypeSourceQuench
	ICMPv4TypeRedirect               = gl.ICMPv4TypeRedirect
	ICMPv4TypeEchoRequest            = gl.ICMPv4TypeEchoRequest
	ICMPv4TypeRouterAdvertisement    = gl.ICMPv4TypeRouterAdvertisement
	ICMPv4TypeRouterSolicitation     = gl.ICMPv4TypeRouterSolicitation
	ICMPv4TypeTimeExceeded           = gl.ICMPv4TypeTimeExceeded
	ICMPv4TypeParameterProblem       = gl.ICMPv4TypeParameterProblem
	ICMPv4TypeTimestampRequest       = gl.ICMPv4TypeTimestampRequest
	ICMPv4TypeTimestampReply         = gl.ICMPv4TypeTimestampReply
	ICMPv4TypeInfoRequest            = gl.ICMPv4TypeInfoRequest
	ICMPv4TypeInfoReply              = gl.ICMPv4TypeInfoReply
	ICMPv4TypeAddressMaskRequest     = gl.ICMPv4TypeAddressMaskRequest
	ICMPv4TypeAddressMaskReply       = gl.ICMPv4TypeAddressMaskReply
)

const (
	ICMPv4CodeNet                            = gl.ICMPv4CodeNet
	ICMPv4CodeHost                           = gl.ICMPv4CodeHost
	ICMPv4CodeProtocol                       = gl.ICMPv4CodeProtocol
	ICMPv4CodePort                           = gl.ICMPv4CodePort
	ICMPv4CodeFragmentationNeeded            = gl.ICMPv4CodeFragmentationNeeded
	ICMPv4CodeSourceRoutingFailed            = gl.ICMPv4CodeSourceRoutingFailed
	ICMPv4CodeNetUnknown                     = gl.ICMPv4CodeNetUnknown
	ICMPv4CodeHostUnknown                    = gl.ICMPv4CodeHostUnknown
	ICMPv4CodeSourceIsolated                 = gl.ICMPv4CodeSourceIsolated
	ICMPv4CodeNetAdminProhibited             = gl.ICMPv4CodeNetAdminProhibited
	ICMPv4CodeHostAdminProhibited            = gl.ICMPv4CodeHostAdminProhibited
	ICMPv4CodeNetTOS                         = gl.ICMPv4CodeNetTOS
	ICMPv4CodeHostTOS                        = gl.ICMPv4CodeHostTOS
	ICMPv4CodeCommAdminProhibited            = gl.ICMPv4CodeCommAdminProhibited
	ICMPv4CodeHostPrecedence                 = gl.ICMPv4CodeHostPrecedence
	ICMPv4CodePrecedenceCutoff               = gl.ICMPv4CodePrecedenceCutoff
	ICMPv4CodeTTLExceeded                    = gl.ICMPv4CodeTTLExceeded
	ICMPv4CodeFragmentReassemblyTimeExceeded = gl.ICMPv4CodeFragmentReassemblyTimeExceeded
	ICMPv4CodePointerIndicatesError          = gl.ICMPv4CodePointerIndicatesError
	ICMPv4CodeMissingOption                  = gl.ICMPv4CodeMissingOption
	ICMPv4CodeBadLength                      = gl.ICMPv4CodeBadLength
	ICMPv4CodeTOSNet                         = gl.ICMPv4CodeTOSNet
	ICMPv4CodeTOSHost                        = gl.ICMPv4CodeTOSHost
)

const (
	ICMPv6TypeDestinationUnreachable                = gl.ICMPv6TypeDestinationUnreachable
	ICMPv6TypePacketTooBig                          = gl.ICMPv6TypePacketTooBig
	ICMPv6TypeTimeExceeded                          = gl.ICMPv6TypeTimeExceeded
	ICMPv6TypeParameterProblem                      = gl.ICMPv6TypeParameterProblem
	ICMPv6TypeEchoRequest                           = gl.ICMPv6TypeEchoRequest
	ICMPv6TypeEchoReply                             = gl.ICMPv6TypeEchoReply
	ICMPv6TypeRouterSolicitation                    = gl.ICMPv6TypeRouterSolicitation
	ICMPv6TypeRouterAdvertisement                   = gl.ICMPv6TypeRouterAdvertisement
	ICMPv6TypeNeighborSolicitation                  = gl.ICMPv6TypeNeighborSolicitation
	ICMPv6TypeNeighborAdvertisement                 = gl.ICMPv6TypeNeighborAdvertisement
	ICMPv6TypeRedirect                              = gl.ICMPv6TypeRedirect
	ICMPv6TypeMLDv1MulticastListenerQueryMessage    = gl.ICMPv6TypeMLDv1MulticastListenerQueryMessage
	ICMPv6TypeMLDv1MulticastListenerReportMessage   = gl.ICMPv6TypeMLDv1MulticastListenerReportMessage
	ICMPv6TypeMLDv1MulticastListenerDoneMessage     = gl.ICMPv6TypeMLDv1MulticastListenerDoneMessage
	ICMPv6TypeMLDv2MulticastListenerReportMessageV2 = gl.ICMPv6TypeMLDv2MulticastListenerReportMessageV2
)

const (
	ICMPv6CodeNoRouteToDst                   = gl.ICMPv6CodeNoRouteToDst
	ICMPv6CodeAdminProhibited                = gl.ICMPv6CodeAdminProhibited
	ICMPv6CodeBeyondScopeOfSrc               = gl.ICMPv6CodeBeyondScopeOfSrc
	ICMPv6CodeAddressUnreachable             = gl.ICMPv6CodeAddressUnreachable
	ICMPv6CodePortUnreachable                = gl.ICMPv6CodePortUnreachable
	ICMPv6CodeSrcAddressFailedPolicy         = gl.ICMPv6CodeSrcAddressFailedPolicy
	ICMPv6CodeRejectRouteToDst               = gl.ICMPv6CodeRejectRouteToDst
	ICMPv6CodeHopLimitExceeded               = gl.ICMPv6CodeHopLimitExceeded
	ICMPv6CodeFragmentReassemblyTimeExceeded = gl.ICMPv6CodeFragmentReassemblyTimeExceeded
	ICMPv6CodeErroneousHeaderField           = gl.ICMPv6CodeErroneousHeaderField
	ICMPv6CodeUnrecognizedNextHeader         = gl.ICMPv6CodeUnrecognizedNextHeader
	ICMPv6CodeUnrecognizedIPv6Option         = gl.ICMPv6CodeUnrecognizedIPv6Option
)
