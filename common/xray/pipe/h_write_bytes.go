package pipe

import (
	"io"

	"github.com/sagernet/sing-box/common/xray/buf"
)

// WriteBytes copies b into the pipe, at most piece bytes each time the pipe is below its limit, and
// returns when all of it is in.
//
// Each write put its data into buffers of its own before, and all of it before it waited for room. A
// proxy protocol that writes records a little larger than one buffer (VLESS encryption: 8192 bytes and
// 21 of its own) took two for each, and an upload was held twice. Here the last buffer is filled up
// first, and what does not fit stays with the caller.
func (w *Writer) WriteBytes(b []byte, piece int) (written int, err error) {
	for written < len(b) {
		n, err := w.pipe.writeBytes(b[written:], piece)
		written += n
		if n > 0 {
			w.pipe.readSignal.Signal()
		}
		switch {
		case err == errBufferFull:
			select {
			case <-w.pipe.writeSignal.Wait():
			case <-w.pipe.done.Wait():
				return written, io.ErrClosedPipe
			}
		case err != nil:
			return written, err
		}
	}
	return written, nil
}

func (p *pipe) writeBytes(b []byte, piece int) (written int, err error) {
	p.Lock()
	defer p.Unlock()
	size := p.data.Len()
	for len(b) > 0 {
		if p.state != open {
			return written, io.ErrClosedPipe
		}
		if p.option.isFull(size) {
			return written, errBufferFull
		}
		var last *buf.Buffer
		if n := len(p.data); n > 0 && p.data[n-1].Available() > 0 {
			last = p.data[n-1]
		} else {
			last = buf.New()
			p.data = append(p.data, last)
		}
		n, _ := last.Write(b[:min(len(b), piece, int(last.Available()))])
		b = b[n:]
		written += n
		size += int32(n)
	}
	return written, nil
}
