package hprof

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// input abstracts "a dump file that can be reopened for each parsing pass".
// Detection needs a look at the head of the stream and the full parse needs a
// second sequential pass, so gzip/zlib inputs are decompressed once per pass
// rather than being written to a temporary file.
type input interface {
	// open returns a fresh stream positioned at byte 0. size is the
	// uncompressed size when known, or -1.
	open() (io.ReadCloser, int64, error)
	name() string
	fileSize() int64
	compression() string
}

// ---------------------------------------------------------------- file input

type fileInput struct {
	path string
	comp string // "none", "gzip", "zlib"
}

func (f *fileInput) name() string { return f.path }

func (f *fileInput) fileSize() int64 {
	st, err := os.Stat(f.path)
	if err != nil {
		return 0
	}
	return st.Size()
}

func (f *fileInput) compression() string { return f.comp }

type wrappedReadCloser struct {
	r  io.Reader
	rc io.Closer
}

func (w *wrappedReadCloser) Read(p []byte) (int, error) { return w.r.Read(p) }
func (w *wrappedReadCloser) Close() error {
	err := w.rc.Close()
	return err
}

func (f *fileInput) open() (io.ReadCloser, int64, error) {
	fh, err := os.Open(f.path)
	if err != nil {
		return nil, 0, err
	}
	br := bufio.NewReaderSize(fh, 1<<20)
	switch f.comp {
	case "gzip":
		gz, err := gzip.NewReader(br)
		if err != nil {
			fh.Close()
			return nil, 0, fmt.Errorf("hprof: %s: gzip: %w", f.path, err)
		}
		return &wrappedReadCloser{r: gz, rc: fh}, -1, nil
	case "zlib":
		zr, err := zlib.NewReader(br)
		if err != nil {
			fh.Close()
			return nil, 0, fmt.Errorf("hprof: %s: zlib: %w", f.path, err)
		}
		return &wrappedReadCloser{r: zr, rc: fh}, -1, nil
	default:
		st, _ := fh.Stat()
		var size int64 = -1
		if st != nil {
			size = st.Size()
		}
		return fh, size, nil
	}
}

// snifffCompression decides how the file is wrapped. Android uploads are
// frequently raw zlib streams (0x78 0x9c) with a misleading .gz suffix, so the
// magic bytes win over the extension.
func sniffCompression(path string) (string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	var m [2]byte
	n, _ := io.ReadFull(fh, m[:])
	if n >= 2 {
		if m[0] == 0x1f && m[1] == 0x8b {
			return "gzip", nil
		}
		// zlib: CMF/FLG where CM==8 and (CMF<<8|FLG) % 31 == 0
		if m[0]&0x0f == 8 && (int(m[0])<<8|int(m[1]))%31 == 0 {
			return "zlib", nil
		}
	}
	return "none", nil
}

// --------------------------------------------------------------- bytes input

type bytesInput struct {
	data []byte
	nm   string
}

func (b *bytesInput) open() (io.ReadCloser, int64, error) {
	return io.NopCloser(bytes.NewReader(b.data)), int64(len(b.data)), nil
}
func (b *bytesInput) name() string        { return b.nm }
func (b *bytesInput) fileSize() int64     { return int64(len(b.data)) }
func (b *bytesInput) compression() string { return "none" }

// ---------------------------------------------------------------- entrypoints

// ParseFile parses an HPROF dump from disk. .hprof, gzip (.gz) and raw zlib
// streams (Android's usual upload format, often misnamed .gz) are all accepted
// and detected by content, so the recover + hprof-conv preprocessing step is
// not needed.
func ParseFile(path string, opts Options) (*Snapshot, error) {
	comp, err := sniffCompression(path)
	if err != nil {
		return nil, err
	}
	in := &fileInput{path: path, comp: comp}
	return parse(in, opts)
}

// ParseBytes parses an in-memory dump. Used by tests and by callers that
// already hold the bytes.
func ParseBytes(data []byte, name string, opts Options) (*Snapshot, error) {
	return parse(&bytesInput{data: data, nm: name}, opts)
}

func wrapTrunc(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

// readHead reads up to n bytes from a fresh stream, tolerating short input.
func readHead(in input, n int) ([]byte, int64, error) {
	rc, size, err := in.open()
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()
	buf := make([]byte, n)
	got, err := io.ReadFull(rc, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		// A truncated or corrupt compressed stream still yields useful bytes.
		if got == 0 {
			return nil, size, fmt.Errorf("hprof: reading %s: %w", in.name(), err)
		}
	}
	return buf[:got], size, nil
}

func isSpaceish(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// looksLikeVersion reports whether the head starts with a plausible HPROF
// version banner.
func looksLikeVersion(head []byte) bool {
	s := string(head)
	return strings.HasPrefix(s, "JAVA PROFILE")
}
