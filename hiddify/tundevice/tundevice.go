// Package tundevice is the interface between the MASQUE transport and its network device. It is the
// reading and writing part of wireguard-go's tun.Device, from which it was taken when sing-box left
// wireguard-go (1.15.0-beta.6).
package tundevice

type Event int

const (
	EventUp = 1 << iota
	EventDown
	EventMTUUpdate
)

// ReadPacket describes a packet read by Device.Read.
type ReadPacket struct {
	Offset int // where it starts in the slab
	Size   int
}

// ReadPacketSpacing is the number of bytes Device.Read leaves before the first packet, between two
// packets, and after the last one.
const ReadPacketSpacing = 64

type Device interface {
	// Read reads one or more packets into slab, describes them in packets, which holds at least BatchSize
	// entries, and returns how many there are.
	Read(slab []byte, packets []ReadPacket) (n int, err error)
	// Write writes the packets, each from offset on, and returns how many.
	Write(bufs [][]byte, offset int) (int, error)
	MTU() (int, error)
	Name() (string, error)
	Events() <-chan Event
	// Close stops the device and closes the events channel.
	Close() error
	BatchSize() int
}
