// Copyright (C) 2026 Hiddify. GPL-3.0-or-later.

// Package mend carries the UDP packets of any protocol over a line that loses some of them, and mends what is lost
// without asking for it again: a round trip late is too late for QUIC, which slows down or stops.
//
//   - Each packet goes out at once, sealed, with a number.
//   - Repair packets follow, each a random linear combination over GF(256) of the last packets (a sliding window, so
//     no packet waits for a block to fill). With n packets of a window missing, any n repairs bring them back.
//   - The receiver tells how much the line lost, and the sender sends as many repairs as that takes, few on a good line.
//     What is lost because the line is full, which the delay before it tells, does not count: more packets are no
//     cure for that, and the protocol inside has to notice it.
//   - The receiver passes on what comes as it comes, and what is mended behind it. It can keep the order for a few
//     milliseconds instead.
//
// The packets have no fixed bytes, and one that was not sealed with the password gets no answer. The layer has no
// forward secrecy: the protocol inside has its own encryption.
package mend

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
)

// The header is one AES block, so all of it looks random:
//
//	sender [6] | counter u40 | kind u8 | number u32
//
// sender is drawn for each session and direction, and counter counts its packets, so a pair never comes twice. They
// are the nonce of AES-128-GCM, whose tag of 12 bytes ends the packet; the header is authenticated with the rest.
const (
	headerSize = 16
	tagSize    = 12
	overhead   = headerSize + tagSize

	kindData     = 1 // number: of the packet; body: when it was sent, u16 in ms | the packet
	kindRepair   = 2 // number: of the first packet covered; body: count u8 | seed u16 | combination
	kindFeedback = 3 // body: highest counter u40 | came u32 | lost u32, both while the line was not full | lost for good u32 | delivered u32

	repairHead   = 3
	lengthSize   = 2 // the combination is of length | packet, padded to the longest
	feedbackSize = 21
	timeSize     = 2

	maxWire    = 1452                                         // of UDP over IPv4 and IPv6 on an Ethernet path
	maxInner   = maxWire - overhead - repairHead - lengthSize // the time fits as well
	MaxPayload = maxInner - 1                                 // and the channel
)

var errAuth = errors.New("mend: not ours")

type keys struct {
	block cipher.Block // of the header
	aead  cipher.AEAD
}

func newKeys(password string, server bool) (send, receive *keys, err error) {
	derive := func(direction string) (*keys, error) {
		material, err := hkdf.Key(sha256.New, []byte(password), []byte("hiddify mend v1"), direction, 32)
		if err != nil {
			return nil, err
		}
		header, err := aes.NewCipher(material[:16])
		if err != nil {
			return nil, err
		}
		body, err := aes.NewCipher(material[16:])
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithTagSize(body, tagSize)
		return &keys{header, aead}, err
	}
	up, err := derive("client to server")
	if err != nil {
		return nil, nil, err
	}
	down, err := derive("server to client")
	if server {
		return down, up, err
	}
	return up, down, err
}

// sealer seals the packets of one sender.
type sealer struct {
	*keys
	sender  [6]byte
	counter atomic.Uint64
}

func newSealer(keys *keys) *sealer {
	s := &sealer{keys: keys}
	_, _ = rand.Read(s.sender[:])
	return s
}

func putUint40(b []byte, v uint64) {
	b[0] = byte(v >> 32)
	binary.BigEndian.PutUint32(b[1:], uint32(v))
}

func uint40(b []byte) uint64 { return uint64(b[0])<<32 | uint64(binary.BigEndian.Uint32(b[1:])) }

// seal makes packet, whose body is in place behind the header, ready to send; it needs room for the tag.
func (s *sealer) seal(packet []byte, kind byte, number uint32) []byte {
	copy(packet, s.sender[:])
	putUint40(packet[6:], s.counter.Add(1))
	packet[11] = kind
	binary.BigEndian.PutUint32(packet[12:], number)
	var nonce [12]byte
	copy(nonce[:], packet[:11])
	packet = s.aead.Seal(packet[:headerSize], nonce[:], packet[headerSize:], packet[:headerSize])
	s.block.Encrypt(packet[:headerSize], packet[:headerSize])
	return packet
}

type header struct {
	sender  uint64
	counter uint64
	kind    byte
	number  uint32
}

// open opens packet in place.
func (k *keys) open(packet []byte) (h header, body []byte, err error) {
	if len(packet) < overhead {
		return h, nil, errAuth
	}
	k.block.Decrypt(packet[:headerSize], packet[:headerSize])
	var nonce [12]byte
	copy(nonce[:], packet[:11])
	body, err = k.aead.Open(packet[headerSize:headerSize], nonce[:], packet[headerSize:], packet[:headerSize])
	if err != nil {
		return h, nil, errAuth
	}
	h.sender = uint64(binary.BigEndian.Uint16(packet))<<32 | uint64(binary.BigEndian.Uint32(packet[2:]))
	h.counter, h.kind, h.number = uint40(packet[6:]), packet[11], binary.BigEndian.Uint32(packet[12:])
	return h, body, nil
}
