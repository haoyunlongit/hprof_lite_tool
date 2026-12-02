package hprof

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrTruncated reports that the dump ends in the middle of a structure. This is
// the normal case in the wild: device-side OOM dumps are frequently cut short
// because the process is killed while writing, or the upload is incomplete.
var ErrTruncated = errors.New("hprof: truncated dump")

// byteSource abstracts "read fields from somewhere" so that the same heap
// sub-record parser works on an in-memory buffer (fast path) and on a stream
// (huge segments).
type byteSource interface {
	u1() (byte, error)
	u2() (uint16, error)
	u4() (uint32, error)
	u8() (uint64, error)
	id() (uint64, error)
	bytes(n int) ([]byte, error)
	skip(n int64) error
	remaining() int64
	pos() int64
}

var le = binary.LittleEndian
var be = binary.BigEndian

// orderOf maps an order name back to an encoding/binary byte order. The
// comparison must use the same spelling as the orderName constants; a typo here
// silently forces big-endian for every dump, which real Android dumps (all
// big-endian) will not reveal.
func orderOf(name string) binary.ByteOrder {
	if name == string(orderLittle) {
		return le
	}
	return be
}

// ---------------------------------------------------------------- slice source

type sliceSource struct {
	b     []byte
	off   int
	idSize int
	order binary.ByteOrder
}

func newSliceSource(b []byte, idSize int, order binary.ByteOrder) *sliceSource {
	return &sliceSource{b: b, idSize: idSize, order: order}
}

func (s *sliceSource) need(n int) error {
	if s.off+n > len(s.b) {
		return fmt.Errorf("%w: need %d bytes at offset %d, only %d left", ErrTruncated, n, s.off, len(s.b)-s.off)
	}
	return nil
}

func (s *sliceSource) u1() (byte, error) {
	if err := s.need(1); err != nil {
		return 0, err
	}
	v := s.b[s.off]
	s.off++
	return v, nil
}

func (s *sliceSource) u2() (uint16, error) {
	if err := s.need(2); err != nil {
		return 0, err
	}
	v := s.order.Uint16(s.b[s.off:])
	s.off += 2
	return v, nil
}

func (s *sliceSource) u4() (uint32, error) {
	if err := s.need(4); err != nil {
		return 0, err
	}
	v := s.order.Uint32(s.b[s.off:])
	s.off += 4
	return v, nil
}

func (s *sliceSource) u8() (uint64, error) {
	if err := s.need(8); err != nil {
		return 0, err
	}
	v := s.order.Uint64(s.b[s.off:])
	s.off += 8
	return v, nil
}

func (s *sliceSource) id() (uint64, error) { return readID(s, s.idSize) }

func (s *sliceSource) bytes(n int) ([]byte, error) {
	if err := s.need(n); err != nil {
		return nil, err
	}
	v := s.b[s.off : s.off+n]
	s.off += n
	return v, nil
}

func (s *sliceSource) skip(n int64) error {
	if n < 0 || int64(s.off)+n > int64(len(s.b)) {
		return fmt.Errorf("%w: skip %d at offset %d", ErrTruncated, n, s.off)
	}
	s.off += int(n)
	return nil
}

func (s *sliceSource) remaining() int64 { return int64(len(s.b) - s.off) }
func (s *sliceSource) pos() int64       { return int64(s.off) }

// --------------------------------------------------------------- stream source

type streamSource struct {
	r      *bufio.Reader
	left   int64
	idSize int
	order  binary.ByteOrder
	at     int64
	buf    [8]byte
}

func newStreamSource(r *bufio.Reader, n int64, idSize int, order binary.ByteOrder) *streamSource {
	return &streamSource{r: r, left: n, idSize: idSize, order: order}
}

func (s *streamSource) fill(n int) ([]byte, error) {
	if int64(n) > s.left {
		return nil, fmt.Errorf("%w: stream source wants %d bytes, %d left", ErrTruncated, n, s.left)
	}
	if _, err := io.ReadFull(s.r, s.buf[:n]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrTruncated
		}
		return nil, err
	}
	s.left -= int64(n)
	s.at += int64(n)
	return s.buf[:n], nil
}

func (s *streamSource) u1() (byte, error) {
	b, err := s.fill(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (s *streamSource) u2() (uint16, error) {
	b, err := s.fill(2)
	if err != nil {
		return 0, err
	}
	return s.order.Uint16(b), nil
}

func (s *streamSource) u4() (uint32, error) {
	b, err := s.fill(4)
	if err != nil {
		return 0, err
	}
	return s.order.Uint32(b), nil
}

func (s *streamSource) u8() (uint64, error) {
	b, err := s.fill(8)
	if err != nil {
		return 0, err
	}
	return s.order.Uint64(b), nil
}

func (s *streamSource) id() (uint64, error) { return readID(s, s.idSize) }

func (s *streamSource) bytes(n int) ([]byte, error) {
	if int64(n) > s.left {
		return nil, fmt.Errorf("%w: stream source wants %d bytes, %d left", ErrTruncated, n, s.left)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(s.r, out); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrTruncated
		}
		return nil, err
	}
	s.left -= int64(n)
	s.at += int64(n)
	return out, nil
}

func (s *streamSource) skip(n int64) error {
	if n < 0 || n > s.left {
		return fmt.Errorf("%w: stream skip %d, %d left", ErrTruncated, n, s.left)
	}
	if _, err := io.CopyN(io.Discard, s.r, n); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return ErrTruncated
		}
		return err
	}
	s.left -= n
	s.at += n
	return nil
}

func (s *streamSource) remaining() int64 { return s.left }
func (s *streamSource) pos() int64       { return s.at }

// readID reads an identifier whose width is idSize (4 or 8). HPROF identifiers
// are the only dynamically sized field in the format, and every parser bug
// that matters starts with hard-coding them.
func readID(src byteSource, idSize int) (uint64, error) {
	if idSize == 4 {
		v, err := src.u4()
		return uint64(v), err
	}
	return src.u8()
}
