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

// Layer types. The numbers match the ones github.com/google/gopacket/layers
// registers, so a gopacket.LayerType value means the same layer with either
// implementation. They are deliberately not registered with gopacket (see the
// package documentation).
const (
	LayerTypeEthernet     gopacket.LayerType = 17
	LayerTypeICMPv4       gopacket.LayerType = 19
	LayerTypeIPv4         gopacket.LayerType = 20
	LayerTypeIPv6         gopacket.LayerType = 21
	LayerTypeTCP          gopacket.LayerType = 44
	LayerTypeUDP          gopacket.LayerType = 45
	LayerTypeIPv6HopByHop gopacket.LayerType = 46
	LayerTypeICMPv6       gopacket.LayerType = 57
	LayerTypeICMPv6Echo   gopacket.LayerType = 132
)

// Endpoint types, with the numbers github.com/google/gopacket/layers uses.
const (
	endpointIPv4    gopacket.EndpointType = 1
	endpointIPv6    gopacket.EndpointType = 2
	endpointTCPPort gopacket.EndpointType = 4
	endpointUDPPort gopacket.EndpointType = 5
)

// BaseLayer is a convenience struct which implements the LayerData and
// LayerPayload functions of the Layer interface.
type BaseLayer struct {
	// Contents is the set of bytes that make up this layer.
	Contents []byte
	// Payload is the set of bytes contained by (but not part of) this Layer.
	Payload []byte
}

// LayerContents returns the bytes of the packet layer.
func (b *BaseLayer) LayerContents() []byte { return b.Contents }

// LayerPayload returns the bytes contained within the packet layer.
func (b *BaseLayer) LayerPayload() []byte { return b.Payload }

// hacky way to zero out memory... there must be a better way?
var lotsOfZeros [1024]byte

// IPv4Decoder decodes a raw IPv4 packet with gopacket.NewPacket.
var IPv4Decoder gopacket.Decoder = gopacket.DecodeFunc(decodeIPv4)

// IPv6Decoder decodes a raw IPv6 packet with gopacket.NewPacket.
var IPv6Decoder gopacket.Decoder = gopacket.DecodeFunc(decodeIPv6)

// nextDecoder returns the decoder for the given layer type: this package's own
// decoder for the layers it implements, or the layer type itself (decoded by
// gopacket's registry, which knows Payload, Fragment and the zero type).
func nextDecoder(t gopacket.LayerType) gopacket.Decoder {
	switch t {
	case LayerTypeEthernet:
		return gopacket.DecodeFunc(decodeEthernet)
	case LayerTypeIPv4:
		return gopacket.DecodeFunc(decodeIPv4)
	case LayerTypeIPv6:
		return gopacket.DecodeFunc(decodeIPv6)
	case LayerTypeTCP:
		return gopacket.DecodeFunc(decodeTCP)
	case LayerTypeUDP:
		return gopacket.DecodeFunc(decodeUDP)
	case LayerTypeICMPv4:
		return gopacket.DecodeFunc(decodeICMPv4)
	case LayerTypeICMPv6:
		return gopacket.DecodeFunc(decodeICMPv6)
	case LayerTypeICMPv6Echo:
		return gopacket.DecodeFunc(decodeICMPv6Echo)
	default:
		return t
	}
}

type layerDecodingLayer interface {
	gopacket.Layer
	DecodeFromBytes([]byte, gopacket.DecodeFeedback) error
	NextLayerType() gopacket.LayerType
}

func decodingLayerDecoder(d layerDecodingLayer, data []byte, p gopacket.PacketBuilder) error {
	err := d.DecodeFromBytes(data, p)
	if err != nil {
		return err
	}
	p.AddLayer(d)
	next := d.NextLayerType()
	if next == gopacket.LayerTypeZero {
		return nil
	}
	return p.NextDecoder(nextDecoder(next))
}
