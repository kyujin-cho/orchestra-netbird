// Copyright 2012 Google, Inc. All rights reserved.
// Copyright 2009-2011 Andreas Krennmair. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE.gopacket file in this directory.

//go:build nb_omit_gopacket

package layers

import (
	"github.com/google/gopacket"
)

// EthernetType is an enumeration of ethernet type values, and acts as a
// decoder for any type it supports.
type EthernetType uint16

const (
	EthernetTypeLLC  EthernetType = 0
	EthernetTypeIPv4 EthernetType = 0x0800
	EthernetTypeIPv6 EthernetType = 0x86DD
)

// LayerType returns the layer type for the ethernet type value, or
// gopacket.LayerTypePayload for types this package does not implement.
func (e EthernetType) LayerType() gopacket.LayerType {
	switch e {
	case EthernetTypeIPv4:
		return LayerTypeIPv4
	case EthernetTypeIPv6:
		return LayerTypeIPv6
	default:
		return gopacket.LayerTypePayload
	}
}

// IPProtocol is an enumeration of IP protocol values, and acts as a decoder
// for any type it supports.
type IPProtocol uint8

const (
	IPProtocolIPv6HopByHop    IPProtocol = 0
	IPProtocolICMPv4          IPProtocol = 1
	IPProtocolIGMP            IPProtocol = 2
	IPProtocolIPv4            IPProtocol = 4
	IPProtocolTCP             IPProtocol = 6
	IPProtocolUDP             IPProtocol = 17
	IPProtocolRUDP            IPProtocol = 27
	IPProtocolIPv6            IPProtocol = 41
	IPProtocolIPv6Routing     IPProtocol = 43
	IPProtocolIPv6Fragment    IPProtocol = 44
	IPProtocolGRE             IPProtocol = 47
	IPProtocolESP             IPProtocol = 50
	IPProtocolAH              IPProtocol = 51
	IPProtocolICMPv6          IPProtocol = 58
	IPProtocolNoNextHeader    IPProtocol = 59
	IPProtocolIPv6Destination IPProtocol = 60
	IPProtocolOSPF            IPProtocol = 89
	IPProtocolIPIP            IPProtocol = 94
	IPProtocolEtherIP         IPProtocol = 97
	IPProtocolVRRP            IPProtocol = 112
	IPProtocolSCTP            IPProtocol = 132
	IPProtocolUDPLite         IPProtocol = 136
	IPProtocolMPLSInIP        IPProtocol = 137
)

// LayerType returns the layer type for the protocol, or
// gopacket.LayerTypePayload for protocols this package does not implement.
func (a IPProtocol) LayerType() gopacket.LayerType {
	switch a {
	case IPProtocolICMPv4:
		return LayerTypeICMPv4
	case IPProtocolIPv4, IPProtocolIPIP:
		return LayerTypeIPv4
	case IPProtocolTCP:
		return LayerTypeTCP
	case IPProtocolUDP:
		return LayerTypeUDP
	case IPProtocolIPv6:
		return LayerTypeIPv6
	case IPProtocolICMPv6:
		return LayerTypeICMPv6
	default:
		return gopacket.LayerTypePayload
	}
}

// String returns the protocol name, matching gopacket's names.
func (a IPProtocol) String() string {
	switch a {
	case IPProtocolIPv6HopByHop:
		return "IPv6HopByHop"
	case IPProtocolICMPv4:
		return "ICMPv4"
	case IPProtocolIGMP:
		return "IGMP"
	case IPProtocolIPv4, IPProtocolIPIP:
		return "IPv4"
	case IPProtocolTCP:
		return "TCP"
	case IPProtocolUDP:
		return "UDP"
	case IPProtocolRUDP:
		return "RUDP"
	case IPProtocolIPv6:
		return "IPv6"
	case IPProtocolIPv6Routing:
		return "IPv6Routing"
	case IPProtocolIPv6Fragment:
		return "IPv6Fragment"
	case IPProtocolGRE:
		return "GRE"
	case IPProtocolESP:
		return "IPSecESP"
	case IPProtocolAH:
		return "IPSecAH"
	case IPProtocolICMPv6:
		return "ICMPv6"
	case IPProtocolNoNextHeader:
		return "NoNextHeader"
	case IPProtocolIPv6Destination:
		return "IPv6Destination"
	case IPProtocolOSPF:
		return "OSPF"
	case IPProtocolEtherIP:
		return "EtherIP"
	case IPProtocolVRRP:
		return "VRRP"
	case IPProtocolSCTP:
		return "SCTP"
	case IPProtocolUDPLite:
		return "UDPLite"
	case IPProtocolMPLSInIP:
		return "MPLS"
	default:
		return "UnknownIPProtocol"
	}
}
