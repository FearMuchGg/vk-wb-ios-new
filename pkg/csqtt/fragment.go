// SPDX-License-Identifier: MIT

package csqtt

import (
	"encoding/binary"
	"sync"
	"time"
)

// Fragmentation constants matching CSQTT 2.5.0 server.
const (
	fragMagic      = 0xCF
	fragHeaderLen  = 8
	fragMaxPayload = 1272
	fragMaxTotal   = 32
	fragSlotCount  = 512
	fragTimeout    = 300 * time.Millisecond
)

// fragHeader is the 8-byte prefix: magic ‖ frag_idx ‖ total_frags ‖ packet_id ‖ total_len.
type fragHeader struct {
	Magic      byte
	FragIdx    byte
	TotalFrags byte
	PacketID   uint16
	TotalLen   uint16
}

func (h fragHeader) encode(dst []byte) {
	dst[0] = h.Magic
	dst[1] = h.FragIdx
	dst[2] = h.TotalFrags
	binary.BigEndian.PutUint16(dst[3:5], h.PacketID)
	binary.BigEndian.PutUint16(dst[5:7], h.TotalLen)
}

func decodeFragHeader(src []byte) (fragHeader, bool) {
	if len(src) < fragHeaderLen || src[0] != fragMagic {
		return fragHeader{}, false
	}
	return fragHeader{
		Magic:      src[0],
		FragIdx:    src[1],
		TotalFrags: src[2],
		PacketID:   binary.BigEndian.Uint16(src[3:5]),
		TotalLen:   binary.BigEndian.Uint16(src[5:7]),
	}, true
}

type fragSlot struct {
	packetID   uint16
	totalFrags byte
	received   []bool
	buffer     []byte
	lastSeen   time.Time
	complete   bool
}

// FragmentReassembler handles reassembly of fragmented UDP packets.
type FragmentReassembler struct {
	mu     sync.Mutex
	slots  [fragSlotCount]*fragSlot
	nextID uint16
}

// NewFragmentReassembler creates a new reassembler.
func NewFragmentReassembler() *FragmentReassembler {
	return &FragmentReassembler{}
}

// Fragment splits a packet into fragments if it exceeds fragMaxPayload.
// Returns the original packet if no fragmentation is needed.
func Fragment(pkt []byte) [][]byte {
	if len(pkt) <= fragMaxPayload {
		return [][]byte{pkt}
	}

	totalFrags := (len(pkt) + fragMaxPayload - 1) / fragMaxPayload
	if totalFrags > fragMaxTotal {
		// Packet too large for protocol limits
		return [][]byte{pkt}
	}

	packetID := uint16(time.Now().UnixNano() & 0xFFFF)
	frags := make([][]byte, 0, totalFrags)

	for i := 0; i < totalFrags; i++ {
		start := i * fragMaxPayload
		end := start + fragMaxPayload
		if end > len(pkt) {
			end = len(pkt)
		}

		header := fragHeader{
			Magic:      fragMagic,
			FragIdx:    byte(i),
			TotalFrags: byte(totalFrags),
			PacketID:   packetID,
			TotalLen:   uint16(len(pkt)),
		}

		frag := make([]byte, fragHeaderLen+(end-start))
		header.encode(frag)
		copy(frag[fragHeaderLen:], pkt[start:end])
		frags = append(frags, frag)
	}

	return frags
}

// Push processes an incoming fragment. If it completes a packet, returns the reassembled packet.
func (r *FragmentReassembler) Push(data []byte) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	header, ok := decodeFragHeader(data)
	if !ok {
		return nil, false
	}

	if header.TotalFrags == 0 || header.TotalFrags > fragMaxTotal || int(header.FragIdx) >= int(header.TotalFrags) {
		return nil, false
	}

	slotIdx := header.PacketID % fragSlotCount
	slot := r.slots[slotIdx]

	if slot == nil || slot.packetID != header.PacketID {
		// New packet
		r.slots[slotIdx] = &fragSlot{
			packetID:   header.PacketID,
			totalFrags: header.TotalFrags,
			received:   make([]bool, header.TotalFrags),
			buffer:     make([]byte, header.TotalLen),
			lastSeen:   time.Now(),
		}
		slot = r.slots[slotIdx]
	}

	// Check if this fragment was already received
	if int(header.FragIdx) < len(slot.received) && !slot.received[header.FragIdx] {
		payloadStart := fragHeaderLen
		payloadEnd := payloadStart + (int(header.TotalLen) - int(header.FragIdx)*fragMaxPayload)
		if payloadEnd > len(slot.buffer) {
			payloadEnd = len(slot.buffer)
		}
		if payloadEnd > len(data) {
			payloadEnd = len(data)
		}

		copy(slot.buffer[int(header.FragIdx)*fragMaxPayload:], data[payloadStart:payloadEnd])
		slot.received[header.FragIdx] = true
		slot.lastSeen = time.Now()

		// Check if all fragments received
		allReceived := true
		for _, recv := range slot.received {
			if !recv {
				allReceived = false
				break
			}
		}

		if allReceived {
			slot.complete = true
			pkt := make([]byte, len(slot.buffer))
			copy(pkt, slot.buffer)
			// Clear slot
			r.slots[slotIdx] = nil
			return pkt, true
		}
	}

	return nil, false
}

// Cleanup removes timed-out incomplete packets.
func (r *FragmentReassembler) Cleanup() {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	for i := range r.slots {
		slot := r.slots[i]
		if slot != nil && !slot.complete && now.Sub(slot.lastSeen) > fragTimeout {
			r.slots[i] = nil
		}
	}
}