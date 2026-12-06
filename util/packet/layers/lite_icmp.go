// Copyright 2012 Google, Inc. All rights reserved.
// Copyright 2009-2011 Andreas Krennmair. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE.gopacket file in this directory.

//go:build nb_omit_gopacket

package layers

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/gopacket"
)

const (
	ICMPv4TypeEchoReply              = 0
	ICMPv4TypeDestinationUnreachable = 3
	ICMPv4TypeSourceQuench           = 4
	ICMPv4TypeRedirect               = 5
	ICMPv4TypeEchoRequest            = 8
	ICMPv4TypeRouterAdvertisement    = 9
	ICMPv4TypeRouterSolicitation     = 10
	ICMPv4TypeTimeExceeded           = 11
	ICMPv4TypeParameterProblem       = 12
	ICMPv4TypeTimestampRequest       = 13
	ICMPv4TypeTimestampReply         = 14
	ICMPv4TypeInfoRequest            = 15
	ICMPv4TypeInfoReply              = 16
	ICMPv4TypeAddressMaskRequest     = 17
	ICMPv4TypeAddressMaskReply       = 18
)

const (
	// DestinationUnreachable
	ICMPv4CodeNet                 = 0
	ICMPv4CodeHost                = 1
	ICMPv4CodeProtocol            = 2
	ICMPv4CodePort                = 3
	ICMPv4CodeFragmentationNeeded = 4
	ICMPv4CodeSourceRoutingFailed = 5
	ICMPv4CodeNetUnknown          = 6
	ICMPv4CodeHostUnknown         = 7
	ICMPv4CodeSourceIsolated      = 8
	ICMPv4CodeNetAdminProhibited  = 9
	ICMPv4CodeHostAdminProhibited = 10
	ICMPv4CodeNetTOS              = 11
	ICMPv4CodeHostTOS             = 12
	ICMPv4CodeCommAdminProhibited = 13
	ICMPv4CodeHostPrecedence      = 14
	ICMPv4CodePrecedenceCutoff    = 15

	// TimeExceeded
	ICMPv4CodeTTLExceeded                    = 0
	ICMPv4CodeFragmentReassemblyTimeExceeded = 1

	// ParameterProblem
	ICMPv4CodePointerIndicatesError = 0
	ICMPv4CodeMissingOption         = 1
	ICMPv4CodeBadLength             = 2

	// Redirect
	// ICMPv4CodeNet  = same as for DestinationUnreachable
	// ICMPv4CodeHost = same as for DestinationUnreachable
	ICMPv4CodeTOSNet  = 2
	ICMPv4CodeTOSHost = 3
)

const (
	// The following are from RFC 4443
	ICMPv6TypeDestinationUnreachable = 1
	ICMPv6TypePacketTooBig           = 2
	ICMPv6TypeTimeExceeded           = 3
	ICMPv6TypeParameterProblem       = 4
	ICMPv6TypeEchoRequest            = 128
	ICMPv6TypeEchoReply              = 129

	// The following are from RFC 4861
	ICMPv6TypeRouterSolicitation    = 133
	ICMPv6TypeRouterAdvertisement   = 134
	ICMPv6TypeNeighborSolicitation  = 135
	ICMPv6TypeNeighborAdvertisement = 136
	ICMPv6TypeRedirect              = 137

	// The following are from RFC 2710
	ICMPv6TypeMLDv1MulticastListenerQueryMessage  = 130
	ICMPv6TypeMLDv1MulticastListenerReportMessage = 131
	ICMPv6TypeMLDv1MulticastListenerDoneMessage   = 132

	// The following are from RFC 3810
	ICMPv6TypeMLDv2MulticastListenerReportMessageV2 = 143
)

const (
	// DestinationUnreachable
	ICMPv6CodeNoRouteToDst           = 0
	ICMPv6CodeAdminProhibited        = 1
	ICMPv6CodeBeyondScopeOfSrc       = 2
	ICMPv6CodeAddressUnreachable     = 3
	ICMPv6CodePortUnreachable        = 4
	ICMPv6CodeSrcAddressFailedPolicy = 5
	ICMPv6CodeRejectRouteToDst       = 6

	// TimeExceeded
	ICMPv6CodeHopLimitExceeded               = 0
	ICMPv6CodeFragmentReassemblyTimeExceeded = 1

	// ParameterProblem
	ICMPv6CodeErroneousHeaderField   = 0
	ICMPv6CodeUnrecognizedNextHeader = 1
	ICMPv6CodeUnrecognizedIPv6Option = 2
)

// typeCodeString formats an ICMP type/code pair the way gopacket does.
// typeStr is empty for an unknown type; usesCode reports whether the type has
// named codes, and codeStr is empty for an unknown code.
func typeCodeString(t, c uint8, typeStr string, usesCode bool, codeStr string) string {
	if typeStr == "" {
		// Unknown ICMP type field
		return fmt.Sprintf("%d(%d)", t, c)
	}
	if !usesCode && c == 0 {
		// The ICMP type does not make use of the code field
		return typeStr
	}
	if !usesCode || codeStr == "" {
		// The code is present anyway, or we don't know it: print the numerical value
		return fmt.Sprintf("%s(Code: %d)", typeStr, c)
	}
	return fmt.Sprintf("%s(%s)", typeStr, codeStr)
}

// icmpv4TypeCodeInfo returns the type name, whether the type has named codes,
// and the code name. Switches instead of gopacket's maps keep this free of
// init-time allocations.
func icmpv4TypeCodeInfo(t, c uint8) (string, bool, string) {
	switch t {
	case ICMPv4TypeDestinationUnreachable:
		var code string
		switch c {
		case ICMPv4CodeNet:
			code = "Net"
		case ICMPv4CodeHost:
			code = "Host"
		case ICMPv4CodeProtocol:
			code = "Protocol"
		case ICMPv4CodePort:
			code = "Port"
		case ICMPv4CodeFragmentationNeeded:
			code = "FragmentationNeeded"
		case ICMPv4CodeSourceRoutingFailed:
			code = "SourceRoutingFailed"
		case ICMPv4CodeNetUnknown:
			code = "NetUnknown"
		case ICMPv4CodeHostUnknown:
			code = "HostUnknown"
		case ICMPv4CodeSourceIsolated:
			code = "SourceIsolated"
		case ICMPv4CodeNetAdminProhibited:
			code = "NetAdminProhibited"
		case ICMPv4CodeHostAdminProhibited:
			code = "HostAdminProhibited"
		case ICMPv4CodeNetTOS:
			code = "NetTOS"
		case ICMPv4CodeHostTOS:
			code = "HostTOS"
		case ICMPv4CodeCommAdminProhibited:
			code = "CommAdminProhibited"
		case ICMPv4CodeHostPrecedence:
			code = "HostPrecedence"
		case ICMPv4CodePrecedenceCutoff:
			code = "PrecedenceCutoff"
		}
		return "DestinationUnreachable", true, code
	case ICMPv4TypeTimeExceeded:
		var code string
		switch c {
		case ICMPv4CodeTTLExceeded:
			code = "TTLExceeded"
		case ICMPv4CodeFragmentReassemblyTimeExceeded:
			code = "FragmentReassemblyTimeExceeded"
		}
		return "TimeExceeded", true, code
	case ICMPv4TypeParameterProblem:
		var code string
		switch c {
		case ICMPv4CodePointerIndicatesError:
			code = "PointerIndicatesError"
		case ICMPv4CodeMissingOption:
			code = "MissingOption"
		case ICMPv4CodeBadLength:
			code = "BadLength"
		}
		return "ParameterProblem", true, code
	case ICMPv4TypeRedirect:
		var code string
		switch c {
		case ICMPv4CodeNet:
			code = "Net"
		case ICMPv4CodeHost:
			code = "Host"
		case ICMPv4CodeTOSNet:
			code = "TOS+Net"
		case ICMPv4CodeTOSHost:
			code = "TOS+Host"
		}
		return "Redirect", true, code
	case ICMPv4TypeSourceQuench:
		return "SourceQuench", false, ""
	case ICMPv4TypeEchoRequest:
		return "EchoRequest", false, ""
	case ICMPv4TypeEchoReply:
		return "EchoReply", false, ""
	case ICMPv4TypeTimestampRequest:
		return "TimestampRequest", false, ""
	case ICMPv4TypeTimestampReply:
		return "TimestampReply", false, ""
	case ICMPv4TypeInfoRequest:
		return "InfoRequest", false, ""
	case ICMPv4TypeInfoReply:
		return "InfoReply", false, ""
	case ICMPv4TypeRouterSolicitation:
		return "RouterSolicitation", false, ""
	case ICMPv4TypeRouterAdvertisement:
		return "RouterAdvertisement", false, ""
	case ICMPv4TypeAddressMaskRequest:
		return "AddressMaskRequest", false, ""
	case ICMPv4TypeAddressMaskReply:
		return "AddressMaskReply", false, ""
	default:
		return "", false, ""
	}
}

func icmpv6TypeCodeInfo(t, c uint8) (string, bool, string) {
	switch t {
	case ICMPv6TypeDestinationUnreachable:
		var code string
		switch c {
		case ICMPv6CodeNoRouteToDst:
			code = "NoRouteToDst"
		case ICMPv6CodeAdminProhibited:
			code = "AdminProhibited"
		case ICMPv6CodeBeyondScopeOfSrc:
			code = "BeyondScopeOfSrc"
		case ICMPv6CodeAddressUnreachable:
			code = "AddressUnreachable"
		case ICMPv6CodePortUnreachable:
			code = "PortUnreachable"
		case ICMPv6CodeSrcAddressFailedPolicy:
			code = "SrcAddressFailedPolicy"
		case ICMPv6CodeRejectRouteToDst:
			code = "RejectRouteToDst"
		}
		return "DestinationUnreachable", true, code
	case ICMPv6TypePacketTooBig:
		return "PacketTooBig", false, ""
	case ICMPv6TypeTimeExceeded:
		var code string
		switch c {
		case ICMPv6CodeHopLimitExceeded:
			code = "HopLimitExceeded"
		case ICMPv6CodeFragmentReassemblyTimeExceeded:
			code = "FragmentReassemblyTimeExceeded"
		}
		return "TimeExceeded", true, code
	case ICMPv6TypeParameterProblem:
		var code string
		switch c {
		case ICMPv6CodeErroneousHeaderField:
			code = "ErroneousHeaderField"
		case ICMPv6CodeUnrecognizedNextHeader:
			code = "UnrecognizedNextHeader"
		case ICMPv6CodeUnrecognizedIPv6Option:
			code = "UnrecognizedIPv6Option"
		}
		return "ParameterProblem", true, code
	case ICMPv6TypeEchoRequest:
		return "EchoRequest", false, ""
	case ICMPv6TypeEchoReply:
		return "EchoReply", false, ""
	case ICMPv6TypeRouterSolicitation:
		return "RouterSolicitation", false, ""
	case ICMPv6TypeRouterAdvertisement:
		return "RouterAdvertisement", false, ""
	case ICMPv6TypeNeighborSolicitation:
		return "NeighborSolicitation", false, ""
	case ICMPv6TypeNeighborAdvertisement:
		return "NeighborAdvertisement", false, ""
	case ICMPv6TypeRedirect:
		return "Redirect", false, ""
	default:
		return "", false, ""
	}
}

type ICMPv4TypeCode uint16

// Type returns the ICMPv4 type field.
func (a ICMPv4TypeCode) Type() uint8 {
	return uint8(a >> 8)
}

// Code returns the ICMPv4 code field.
func (a ICMPv4TypeCode) Code() uint8 {
	return uint8(a)
}

func (a ICMPv4TypeCode) String() string {
	t, c := a.Type(), a.Code()
	typeStr, usesCode, codeStr := icmpv4TypeCodeInfo(t, c)
	return typeCodeString(t, c, typeStr, usesCode, codeStr)
}

func (a ICMPv4TypeCode) GoString() string {
	return fmt.Sprintf("layers.ICMPv4TypeCode(%d, %d)", a.Type(), a.Code())
}

// SerializeTo writes the ICMPv4TypeCode value to the 'bytes' buffer.
func (a ICMPv4TypeCode) SerializeTo(bytes []byte) {
	binary.BigEndian.PutUint16(bytes, uint16(a))
}

// CreateICMPv4TypeCode is a convenience function to create an ICMPv4TypeCode
// gopacket type from the ICMPv4 type and code values.
func CreateICMPv4TypeCode(typ uint8, code uint8) ICMPv4TypeCode {
	return ICMPv4TypeCode(uint16(typ)<<8 | uint16(code))
}

// ICMPv4 is the layer for IPv4 ICMP packet data.
type ICMPv4 struct {
	BaseLayer
	TypeCode ICMPv4TypeCode
	Checksum uint16
	Id       uint16
	Seq      uint16
}

// LayerType returns LayerTypeICMPv4.
func (i *ICMPv4) LayerType() gopacket.LayerType { return LayerTypeICMPv4 }

// DecodeFromBytes decodes the given bytes into this layer.
func (i *ICMPv4) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 8 {
		df.SetTruncated()
		return errors.New("ICMP layer less then 8 bytes for ICMPv4 packet")
	}
	i.TypeCode = CreateICMPv4TypeCode(data[0], data[1])
	i.Checksum = binary.BigEndian.Uint16(data[2:4])
	i.Id = binary.BigEndian.Uint16(data[4:6])
	i.Seq = binary.BigEndian.Uint16(data[6:8])
	i.BaseLayer = BaseLayer{data[:8], data[8:]}
	return nil
}

// SerializeTo writes the serialized form of this layer into the
// SerializationBuffer, implementing gopacket.SerializableLayer.
func (i *ICMPv4) SerializeTo(b gopacket.SerializeBuffer, opts gopacket.SerializeOptions) error {
	bytes, err := b.PrependBytes(8)
	if err != nil {
		return err
	}
	i.TypeCode.SerializeTo(bytes)
	binary.BigEndian.PutUint16(bytes[4:], i.Id)
	binary.BigEndian.PutUint16(bytes[6:], i.Seq)
	if opts.ComputeChecksums {
		bytes[2] = 0
		bytes[3] = 0
		i.Checksum = tcpipChecksum(b.Bytes(), 0)
	}
	binary.BigEndian.PutUint16(bytes[2:], i.Checksum)
	return nil
}

// CanDecode returns the set of layer types that this DecodingLayer can decode.
func (i *ICMPv4) CanDecode() gopacket.LayerClass {
	return LayerTypeICMPv4
}

// NextLayerType returns the layer type contained by this DecodingLayer.
func (i *ICMPv4) NextLayerType() gopacket.LayerType {
	return gopacket.LayerTypePayload
}

func decodeICMPv4(data []byte, p gopacket.PacketBuilder) error {
	i := &ICMPv4{}
	return decodingLayerDecoder(i, data, p)
}

type ICMPv6TypeCode uint16

// Type returns the ICMPv6 type field.
func (a ICMPv6TypeCode) Type() uint8 {
	return uint8(a >> 8)
}

// Code returns the ICMPv6 code field.
func (a ICMPv6TypeCode) Code() uint8 {
	return uint8(a)
}

func (a ICMPv6TypeCode) String() string {
	t, c := a.Type(), a.Code()
	typeStr, usesCode, codeStr := icmpv6TypeCodeInfo(t, c)
	return typeCodeString(t, c, typeStr, usesCode, codeStr)
}

func (a ICMPv6TypeCode) GoString() string {
	return fmt.Sprintf("layers.ICMPv6TypeCode(%d, %d)", a.Type(), a.Code())
}

// SerializeTo writes the ICMPv6TypeCode value to the 'bytes' buffer.
func (a ICMPv6TypeCode) SerializeTo(bytes []byte) {
	binary.BigEndian.PutUint16(bytes, uint16(a))
}

// CreateICMPv6TypeCode is a convenience function to create an ICMPv6TypeCode
// gopacket type from the ICMPv6 type and code values.
func CreateICMPv6TypeCode(typ uint8, code uint8) ICMPv6TypeCode {
	return ICMPv6TypeCode(uint16(typ)<<8 | uint16(code))
}

// ICMPv6 is the layer for IPv6 ICMP packet data
type ICMPv6 struct {
	BaseLayer
	TypeCode ICMPv6TypeCode
	Checksum uint16
	// TypeBytes is deprecated and always nil.
	TypeBytes []byte
	tcpipchecksum
}

// LayerType returns LayerTypeICMPv6.
func (i *ICMPv6) LayerType() gopacket.LayerType { return LayerTypeICMPv6 }

// DecodeFromBytes decodes the given bytes into this layer.
func (i *ICMPv6) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 4 {
		df.SetTruncated()
		return errors.New("ICMP layer less then 4 bytes for ICMPv6 packet")
	}
	i.TypeCode = CreateICMPv6TypeCode(data[0], data[1])
	i.Checksum = binary.BigEndian.Uint16(data[2:4])
	i.BaseLayer = BaseLayer{data[:4], data[4:]}
	return nil
}

// SerializeTo writes the serialized form of this layer into the
// SerializationBuffer, implementing gopacket.SerializableLayer.
func (i *ICMPv6) SerializeTo(b gopacket.SerializeBuffer, opts gopacket.SerializeOptions) error {
	bytes, err := b.PrependBytes(4)
	if err != nil {
		return err
	}
	i.TypeCode.SerializeTo(bytes)
	if opts.ComputeChecksums {
		bytes[2] = 0
		bytes[3] = 0
		csum, err := i.computeChecksum(b.Bytes(), IPProtocolICMPv6)
		if err != nil {
			return err
		}
		i.Checksum = csum
	}
	binary.BigEndian.PutUint16(bytes[2:], i.Checksum)
	return nil
}

// CanDecode returns the set of layer types that this DecodingLayer can decode.
func (i *ICMPv6) CanDecode() gopacket.LayerClass {
	return LayerTypeICMPv6
}

// NextLayerType returns the layer type contained by this DecodingLayer:
// LayerTypeICMPv6Echo for echo messages, gopacket.LayerTypePayload otherwise
// (the other ICMPv6 message layers are not implemented here).
func (i *ICMPv6) NextLayerType() gopacket.LayerType {
	switch i.TypeCode.Type() {
	case ICMPv6TypeEchoRequest, ICMPv6TypeEchoReply:
		return LayerTypeICMPv6Echo
	}
	return gopacket.LayerTypePayload
}

func decodeICMPv6(data []byte, p gopacket.PacketBuilder) error {
	i := &ICMPv6{}
	return decodingLayerDecoder(i, data, p)
}

// ICMPv6Echo represents the structure of a ping.
type ICMPv6Echo struct {
	BaseLayer
	Identifier uint16
	SeqNumber  uint16
}

// LayerType returns LayerTypeICMPv6Echo.
func (i *ICMPv6Echo) LayerType() gopacket.LayerType {
	return LayerTypeICMPv6Echo
}

// CanDecode returns the set of layer types that this DecodingLayer can decode.
func (i *ICMPv6Echo) CanDecode() gopacket.LayerClass {
	return LayerTypeICMPv6Echo
}

// NextLayerType returns the layer type contained by this DecodingLayer.
func (i *ICMPv6Echo) NextLayerType() gopacket.LayerType {
	return gopacket.LayerTypePayload
}

// DecodeFromBytes decodes the given bytes into this layer.
func (i *ICMPv6Echo) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 4 {
		df.SetTruncated()
		return errors.New("ICMP layer less then 4 bytes for ICMPv6 Echo")
	}
	i.Identifier = binary.BigEndian.Uint16(data[0:2])
	i.SeqNumber = binary.BigEndian.Uint16(data[2:4])

	return nil
}

// SerializeTo writes the serialized form of this layer into the
// SerializationBuffer, implementing gopacket.SerializableLayer.
func (i *ICMPv6Echo) SerializeTo(b gopacket.SerializeBuffer, opts gopacket.SerializeOptions) error {
	buf, err := b.PrependBytes(4)
	if err != nil {
		return err
	}

	binary.BigEndian.PutUint16(buf, i.Identifier)
	binary.BigEndian.PutUint16(buf[2:], i.SeqNumber)
	return nil
}

func decodeICMPv6Echo(data []byte, p gopacket.PacketBuilder) error {
	i := &ICMPv6Echo{}
	return decodingLayerDecoder(i, data, p)
}
