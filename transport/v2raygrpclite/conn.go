package v2raygrpclite

import (
	std_bufio "bufio"
	"encoding/binary"
	"net"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/varbin"
)

// kanged from: https://github.com/Qv2ray/gun-lite

var _ net.Conn = (*GunConn)(nil)

type GunConn struct {
	net.Conn
	reader        *std_bufio.Reader
	readRemaining uint64
	hMessageLeft  uint64 //H: of the message, after the data of readRemaining: more data in Xray's multi mode
}

func newGunConn(conn net.Conn) *GunConn {
	return &GunConn{Conn: conn, reader: std_bufio.NewReader(conn)}
}

func (c *GunConn) Read(b []byte) (n int, err error) {
	for c.readRemaining == 0 {
		if c.hMessageLeft == 0 { //H
			header, err := c.reader.Peek(5)
			if err != nil {
				return 0, err
			}
			c.hMessageLeft = uint64(binary.BigEndian.Uint32(header[1:])) //H
			c.reader.Discard(5)                                          //H
			continue                                                     //H
		} //H
		header, err := c.reader.Peek(int(min(c.hMessageLeft, 1+binary.MaxVarintLen64))) //H
		if err != nil {
			return 0, err
		}
		size, n := binary.Uvarint(header[1:])            //H
		if n <= 0 || size > c.hMessageLeft-uint64(1+n) { //H
			return 0, E.New("invalid gRPC message length")
		}
		c.reader.Discard(1 + n)              //H
		c.hMessageLeft -= uint64(1+n) + size //H
		c.readRemaining = size
	}
	if uint64(len(b)) > c.readRemaining {
		b = b[:c.readRemaining]
	}
	n, err = c.reader.Read(b)
	c.readRemaining -= uint64(n)
	return
}

func (c *GunConn) Write(b []byte) (int, error) {
	headroom := c.FrontHeadroom()
	buffer := buf.NewSize(headroom + len(b))
	buffer.Resize(headroom, 0)
	common.Must1(buffer.Write(b))
	err := c.WriteBuffer(buffer)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *GunConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	dataLen := buffer.Len()
	varLen := varbin.UvarintLen(uint64(dataLen))
	header := buffer.ExtendHeader(6 + varLen)
	header[0] = 0x00
	binary.BigEndian.PutUint32(header[1:5], uint32(1+varLen+dataLen))
	header[5] = 0x0A
	binary.PutUvarint(header[6:], uint64(dataLen))
	return common.Error(c.Conn.Write(buffer.Bytes()))
}

func (c *GunConn) FrontHeadroom() int {
	return 6 + binary.MaxVarintLen64
}

func (c *GunConn) Upstream() any {
	return c.Conn
}
