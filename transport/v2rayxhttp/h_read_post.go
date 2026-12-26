package xhttp

import (
	"errors"
	"io"
)

// hReadPost reads the body of one upload, up to most bytes. length is what the request says it has, less
// than 0 when it does not.
//
// io.ReadAll grew a buffer to the size of the post again and again: a post of 1 MB took five, which was
// nine tenths of all that the server left for the garbage collector. The size is known. It is taken once
// hTrustedPost bytes have come, so that nobody has the server allocate by a header alone.
func hReadPost(body io.Reader, length int64, most int) ([]byte, error) {
	const hTrustedPost = 64 << 10
	if length < 0 || length > int64(most) {
		return io.ReadAll(io.LimitReader(body, int64(most)))
	}
	post := make([]byte, min(int(length), hTrustedPost))
	n, err := io.ReadFull(body, post)
	if err == nil && n < int(length) {
		whole := make([]byte, length)
		copy(whole, post)
		var more int
		more, err = io.ReadFull(body, whole[n:])
		post, n = whole, n+more
	}
	if errors.Is(err, io.EOF) && length == 0 {
		err = nil
	}
	return post[:n], err
}
