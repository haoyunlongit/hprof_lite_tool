package hprof

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

type passKind int

const (
	passPrescan passKind = iota
	passFull
)

// Parser holds state shared by the two sequential passes over the dump.
//
// Pass 1 (prescan) collects STRING records and CLASS_DUMP field tables.
// Pass 2 (full) builds the object graph. Two passes are not an optimisation
// choice but a correctness requirement: HPROF instance bodies are positional,
// so an INSTANCE_DUMP can only be decoded once its class's field descriptors
// are known, and real Android dumps do place instances before some of their
// class dumps.
type Parser struct {
	opts Options
	in   input
	f    format
	snap *Snapshot

	strings       map[uint64]string
	classByObjID  map[uint64]*Class
	loadedClasses map[uint64]uint64
	classOrder    []*Class

	recCounts map[byte]int64
	subCounts map[byte]int64
	stats     ParseStats
	warned    map[string]bool

	buf     []byte
	ebTo    []int32
	ebField []int32

	heapsSeen      map[string]bool
	missingClasses map[uint64]bool

	suppressedWarnings int

	// heapCarry holds the trailing bytes of a heap sub-record that was split
	// across two segments, and heapBuf is the scratch buffer used to join it
	// with the next segment.
	heapCarry []byte
	heapBuf   []byte

	// probe makes the sub-record walker stop at the first anomaly instead of
	// resynchronising. Format detection uses it to score candidate layouts.
	probe bool
}

// parse is the shared entrypoint for ParseFile and ParseBytes.
func parse(in input, opts Options) (*Snapshot, error) {
	started := time.Now()
	f, err := detectFormat(in, opts)
	if err != nil {
		return nil, err
	}
	p := &Parser{
		opts:          opts,
		in:            in,
		f:             f,
		strings:       make(map[uint64]string, 4096),
		classByObjID:  make(map[uint64]*Class, 4096),
		loadedClasses: make(map[uint64]uint64, 4096),
		recCounts:     map[byte]int64{},
		subCounts:     map[byte]int64{},
		warned:        map[string]bool{},
		stats:         newParseStats(in.name()),
	}
	p.stats.Version = f.Version
	p.stats.IDSize = f.IDSize
	p.stats.FileSize = in.fileSize()
	p.stats.Gzipped = in.compression() != "none"
	if p.stats.Gzipped {
		p.stats.Gzipped = in.compression() == "gzip"
	}
	p.snap = &Snapshot{
		Path:         in.name(),
		Opts:         opts,
		idmap:        newIDMap(1 << 16),
		classByObjID: p.classByObjID,
		Detected: DetectedFileFormat{
			Version:        f.Version,
			ByteOrder:      string(f.Order),
			Dialect:        dialectName(f.Dialect),
			IDSize:         f.IDSize,
			HasTimestamp:   f.HasStamp,
			DetectionScore: f.Score,
		},
	}

	// ---- pass 1: class metadata ----
	p.trace("detected %s idSize=%d score=%.2f; pass 1 (class metadata) ...", f.String(), f.IDSize, f.Score)
	ts, err := p.runPass(passPrescan)
	if err != nil {
		if !opts.Tolerant {
			return nil, err
		}
		p.truncated(err)
	}
	p.stats.Timestamp = ts
	p.resolvePrescan()
	p.trace("pass 1 done: %d classes, %d strings; pass 2 (object graph) ...", len(p.snap.Classes), len(p.strings))

	// ---- pass 2: object graph ----
	if _, err := p.runPass(passFull); err != nil {
		if !opts.Tolerant {
			return nil, err
		}
		p.truncated(err)
	}
	p.trace("pass 2 done: %d nodes, %d edges; building dominator tree ...", len(p.snap.IDs), len(p.snap.EdgeTo))
	p.finalize()

	p.snap.ParseTimeMS = time.Since(started).Milliseconds()
	p.snap.stats = p.stats
	p.trace("parse complete in %d ms", p.snap.ParseTimeMS)
	return p.snap, nil
}

// trace writes progress to stderr when HPROF_TRACE is set. Parsing a multi-GB
// dump takes long enough that silence is indistinguishable from a hang.
func (p *Parser) trace(format string, args ...any) {
	if os.Getenv("HPROF_TRACE") == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "[hprof] "+format+"\n", args...)
}

func (p *Parser) truncated(err error) {
	p.stats.Truncated = true
	p.warn("parse stopped early: %v", err)
}

func (p *Parser) warn(format string, args ...any) {
	key := fmt.Sprintf(format, args...)
	const maxDistinct = 256
	if len(p.warned) >= maxDistinct {
		p.suppressedWarnings++
		return
	}
	if p.warned[key] {
		return
	}
	p.warned[key] = true
	const maxWarn = 60
	if len(p.stats.Warnings) < maxWarn {
		p.stats.Warnings = append(p.stats.Warnings, key)
	}
}

// runPass re-opens the input and performs one full sequential walk.
func (p *Parser) runPass(pass passKind) (uint64, error) {
	rc, _, err := p.in.open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	br := bufio.NewReaderSize(rc, 1<<20)
	ts, err := p.readBanner(br)
	if err != nil {
		return 0, err
	}
	if err := p.walk(br, pass); err != nil {
		return ts, err
	}
	return ts, nil
}

// readBanner consumes the version string, the identifier size and the optional
// timestamp. The values were already taken from the detection prefix.
func (p *Parser) readBanner(br *bufio.Reader) (uint64, error) {
	n := 0
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, wrapTrunc(err)
		}
		n++
		if b == 0 {
			break
		}
		if n > 64 {
			return 0, fmt.Errorf("hprof: %s: version banner is not NUL terminated", p.in.name())
		}
	}
	var b4 [4]byte
	if _, err := io.ReadFull(br, b4[:]); err != nil {
		return 0, wrapTrunc(err)
	}
	var ts uint64
	if p.f.HasStamp {
		var b8 [8]byte
		if _, err := io.ReadFull(br, b8[:]); err != nil {
			return 0, wrapTrunc(err)
		}
		ts = orderOf(string(p.f.Order)).Uint64(b8[:])
	}
	return ts, nil
}

// walk iterates every top-level record.
func (p *Parser) walk(br *bufio.Reader, pass passKind) error {
	var hdr [8]byte
	var pos int64
	for {
		tag, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return wrapTrunc(err)
		}
		pos++
		hl := p.f.recordHeaderLen(tag)
		if _, err := io.ReadFull(br, hdr[:hl]); err != nil {
			return wrapTrunc(err)
		}
		pos += int64(hl)
		length, _, err := p.f.interpretHeader(tag, hdr[:])
		if err != nil {
			return fmt.Errorf("%w (record 0x%02x %s at offset %d)", err, tag, RecordTagName(tag), pos)
		}
		if pass == passFull {
			p.recCounts[tag]++
		}
		interesting := tag == TagStringUTF8 || tag == TagLoadClass ||
			tag == TagHeapDump || tag == TagHeapDumpSegment
		if !interesting {
			if err := skipN(br, int64(length)); err != nil {
				return fmt.Errorf("%w (skipping %s of %d bytes at offset %d)", err, RecordTagName(tag), length, pos)
			}
			pos += int64(length)
			continue
		}
		if int64(length) <= p.opts.MaxInlineBody {
			if int64(cap(p.buf)) < int64(length) {
				p.buf = make([]byte, length)
			}
			b := p.buf[:length]
			if _, err := io.ReadFull(br, b); err != nil {
				return fmt.Errorf("%w (reading %s body of %d bytes at offset %d)", err, RecordTagName(tag), length, pos)
			}
			pos += int64(length)
			if err := p.handle(tag, newSliceSource(b, p.f.IDSize, orderOf(string(p.f.Order))), pass); err != nil {
				return err
			}
			continue
		}
		// Very large segment: parse it as a stream so the buffered body never
		// has to fit in memory.
		src := newStreamSource(br, int64(length), p.f.IDSize, orderOf(string(p.f.Order)))
		if err := p.handle(tag, src, pass); err != nil {
			return err
		}
		if r := src.remaining(); r > 0 {
			if err := src.skip(r); err != nil {
				return wrapTrunc(err)
			}
		}
		pos += int64(length)
	}
}

func skipN(br *bufio.Reader, n int64) error {
	if n < 0 {
		return fmt.Errorf("hprof: negative skip %d", n)
	}
	if n == 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, br, n)
	return wrapTrunc(err)
}

func (p *Parser) handle(tag byte, src byteSource, pass passKind) error {
	switch tag {
	case TagStringUTF8:
		return p.parseString(src, pass)
	case TagLoadClass:
		return p.parseLoadClass(src, pass)
	case TagHeapDump, TagHeapDumpSegment:
		return p.handleHeap(src, pass)
	default:
		return nil
	}
}

// handleHeap consumes one heap dump record body. Bodies are assembled in memory
// and fed to the continuous sub-record parser; a body larger than
// MaxInlineBody is parsed on its own, which is safe because a record that large
// is a single self-contained chunk in practice.
func (p *Parser) handleHeap(src byteSource, pass passKind) error {
	n := src.remaining()
	if n <= 0 {
		return nil
	}
	if n > p.opts.MaxInlineBody {
		p.stats.ResyncWarnings++
		p.warn("heap dump chunk of %d bytes exceeds the inline limit; parsing it standalone (a sub-record split across it cannot be joined)", n)
		p.heapCarry = p.heapCarry[:0]
		for src.remaining() > 0 {
			if err := p.parseSubInline(src, pass); err != nil {
				return nil
			}
		}
		return nil
	}
	b, err := src.bytes(int(n))
	if err != nil {
		return err
	}
	p.feedHeapBody(b, pass)
	return nil
}

// parseSubInline decodes one sub-record straight from a stream source.
func (p *Parser) parseSubInline(src byteSource, pass passKind) error {
	tag, err := src.u1()
	if err != nil {
		return err
	}
	if pass == passFull {
		p.subCounts[tag]++
	}
	if err := p.parseSub(tag, src, pass); err != nil {
		if errors.Is(err, ErrTruncated) {
			return nil
		}
		p.stats.ResyncWarnings++
		p.warn("heap sub-record %s could not be parsed: %v", heapSubName(tag), err)
		return err
	}
	return nil
}

// parseString handles STRING_IN_UTF8: id + raw UTF-8 bytes.
func (p *Parser) parseString(src byteSource, pass passKind) error {
	id, err := src.id()
	if err != nil {
		return err
	}
	n := src.remaining()
	if pass != passPrescan {
		return src.skip(n)
	}
	b, err := src.bytes(int(n))
	if err != nil {
		return err
	}
	p.strings[id] = string(b)
	return nil
}

// parseLoadClass handles LOAD_CLASS. The Dalvik short dialect omits the class
// serial number and the stack trace serial, which is why the body length is a
// reliable dialect discriminator.
func (p *Parser) parseLoadClass(src byteSource, pass passKind) error {
	if p.f.Dialect != dialectDalvikShort {
		if _, err := src.u4(); err != nil { // class serial
			return err
		}
	}
	classObj, err := src.id()
	if err != nil {
		return err
	}
	if p.f.Dialect != dialectDalvikShort {
		if _, err := src.u4(); err != nil { // stack trace serial
			return err
		}
	}
	nameID, err := src.id()
	if err != nil {
		return err
	}
	if pass == passPrescan {
		p.loadedClasses[classObj] = nameID
	}
	return nil
}

// ---------------------------------------------------------------- heap dump

// feedHeapBody appends one heap dump segment body to the pending sub-record
// stream and parses every complete sub-record in it.
//
// Segments are NOT record-aligned. Android's writer flushes fixed-size buffers
// (most of them exactly 640 bytes in real dumps), so a sub-record routinely
// straddles two segments; parsing each segment independently throws away most
// of an Android dump. The trailing partial record is carried into the next
// segment instead.
func (p *Parser) feedHeapBody(body []byte, pass passKind) {
	n := len(p.heapCarry) + len(body)
	if cap(p.heapBuf) < n {
		p.heapBuf = make([]byte, n, n*2)
	}
	buf := p.heapBuf[:n]
	copy(buf, p.heapCarry)
	copy(buf[len(p.heapCarry):], body)

	consumed, records, _ := p.parseSubRecords(buf, pass)
	rest := buf[consumed:]

	if len(rest) > maxHeapCarry && records == 0 {
		// A record that never completes is malformed rather than split: drop
		// the carry so the next segment starts clean. Alignment for the rest of
		// the dump is lost, which is reported.
		p.stats.ResyncWarnings++
		p.warn("dropped %d unparseable bytes of heap data (no sub-record could be decoded)", len(rest))
		rest = nil
	}
	p.heapCarry = append(p.heapCarry[:0], rest...)
	p.heapBuf = buf
}

// maxHeapCarry bounds how much incomplete sub-record data is held between
// segments. Real records are orders of magnitude smaller (the largest object in
// a dump is a primitive array, and Android strips its payload).
const maxHeapCarry = 64 << 20

// parseSubRecords decodes heap sub-records from buf and returns how many bytes
// were consumed and how many records were decoded.
//
// Each record's total length is measured before it is parsed, which is what
// makes the "incomplete because the segment ended" case distinguishable from
// "corrupt": only the former is carried into the next segment. A record whose
// measured length is impossible cannot desynchronise the whole dump, because
// resynchronisation is a one byte shift with a bounded cost.
func (p *Parser) parseSubRecords(buf []byte, pass passKind) (consumed int, records int, err error) {
	off := 0
	for off < len(buf) {
		tag := buf[off]
		length, mstate := p.measureSub(buf, off)
		if mstate == measureNeedMore {
			// The record's own header is not fully present yet: it continues in
			// the next segment.
			return off, records, nil
		}
		if mstate == measureBad || length > maxHeapCarry {
			if p.probe {
				return off, records, nil
			}
			p.stats.ResyncWarnings++
			p.warn("cannot decode heap sub-record 0x%02x at stream offset %d; resynchronising", tag, off)
			off++
			continue
		}
		if off+length > len(buf) {
			// The record continues in the next segment. It is not counted yet:
			// it will be counted when the carry is joined and parsed whole.
			return off, records, nil
		}
		// Count only records that are actually decoded, so that a record split
		// across two segments is not tallied twice.
		if pass == passFull {
			p.subCounts[tag]++
		}
		src := newSliceSource(buf[off+1:off+length], p.f.IDSize, orderOf(string(p.f.Order)))
		if perr := p.parseSub(tag, src, pass); perr != nil {
			if p.probe {
				return off, records, nil
			}
			p.stats.ResyncWarnings++
			p.warn("heap sub-record %s at stream offset %d could not be parsed: %v", heapSubName(tag), off, perr)
		} else {
			records++
		}
		off += length
	}
	return len(buf), records, nil
}

// measureState is the outcome of measuring a heap sub-record.
type measureState int

const (
	// measureOK means the record's total length is known.
	measureOK measureState = iota
	// measureNeedMore means the bytes needed to even measure the record are not
	// all present yet, which happens when a segment boundary cuts it in two.
	measureNeedMore
	// measureBad means the record cannot be decoded at all (unknown tag or an
	// impossible structure) and the stream must be resynchronised.
	measureBad
)

// measureSub returns the total length in bytes (tag byte included) of the heap
// sub-record starting at buf[off:].
//
// Telling "cut off by a segment boundary" apart from "corrupt" is the whole
// point: records routinely straddle segments, so treating a short buffer as
// corruption would destroy the alignment of an entire Android dump, while
// treating corruption as a short buffer would stall the walk forever.
//
// This mirrors the layouts in parseSub; keeping the two in step is the price of
// not having to speculate.
func (p *Parser) measureSub(buf []byte, off int) (int, measureState) {
	is := p.f.IDSize
	dv := p.f.Dialect == dialectDalvikShort
	n := len(buf)
	o := orderOf(string(p.f.Order))

	// Fixed-width helpers that report "need more" rather than "bad".
	u2 := func(i int) (int, measureState) {
		if i+2 > n {
			return 0, measureNeedMore
		}
		return int(o.Uint16(buf[i:])), measureOK
	}
	u4 := func(i int) (int, measureState) {
		if i+4 > n {
			return 0, measureNeedMore
		}
		return int(o.Uint32(buf[i:])), measureOK
	}
	need := func(i, count int) measureState {
		if i+count > n {
			return measureNeedMore
		}
		return measureOK
	}

	tag := buf[off]
	pos := off + 1
	switch tag {
	case SubClassDump:
		if st := need(pos, is); st != measureOK {
			return 0, st
		}
		pos += is
		if !dv {
			pos += 4
		}
		pos += is
		if !dv {
			pos += 5 * is
		}
		pos += 4
		if !dv {
			cp, st := u2(pos)
			if st != measureOK {
				return 0, st
			}
			pos += 2
			for i := 0; i < cp; i++ {
				if st := need(pos, 2); st != measureOK {
					return 0, st
				}
				pos += 2
				w, st := valueWidth(buf, pos, is)
				if st != measureOK {
					return 0, st
				}
				pos += w
			}
		}
		ns, st := u2(pos)
		if st != measureOK {
			return 0, st
		}
		pos += 2
		for i := 0; i < ns; i++ {
			if st := need(pos, is+1); st != measureOK {
				return 0, st
			}
			pos += is
			w, st := valueWidth(buf, pos, is)
			if st != measureOK {
				return 0, st
			}
			pos += w
		}
		ni, st := u2(pos)
		if st != measureOK {
			return 0, st
		}
		pos += 2 + ni*(is+1)
		if pos > n {
			return 0, measureNeedMore
		}
		return pos - off, measureOK
	case SubInstanceDump:
		if st := need(pos, is); st != measureOK {
			return 0, st
		}
		pos += is
		if !dv {
			pos += 4
		}
		if st := need(pos, is+4); st != measureOK {
			return 0, st
		}
		pos += is
		nb, _ := u4(pos)
		return pos + 4 + nb - off, measureOK
	case SubObjArrayDump:
		if st := need(pos, is); st != measureOK {
			return 0, st
		}
		pos += is
		if !dv {
			pos += 4
		}
		if st := need(pos, 4+is); st != measureOK {
			return 0, st
		}
		cnt, _ := u4(pos)
		pos += 4 + is
		return pos + cnt*is - off, measureOK
	case SubPrimArrayDump, SubPrimArrayNoData:
		if st := need(pos, is); st != measureOK {
			return 0, st
		}
		pos += is
		if !dv {
			pos += 4
		}
		if st := need(pos, 5); st != measureOK {
			return 0, st
		}
		cnt, _ := u4(pos)
		pos += 4
		es, known := primSize[buf[pos]]
		if !known {
			return 0, measureBad
		}
		pos++
		if tag == SubPrimArrayDump && p.f.PrimArrayHasData {
			return pos + cnt*int(es) - off, measureOK
		}
		return pos - off, measureOK
	case SubHeapDumpInfo:
		if dv {
			if st := need(pos, 5); st != measureOK {
				return 0, st
			}
			return 1 + 1 + 4, measureOK
		}
		if st := need(pos, 4+is); st != measureOK {
			return 0, st
		}
		return 1 + 4 + is, measureOK
	case SubRootJNIGlobal:
		if st := need(pos, 2*is); st != measureOK {
			return 0, st
		}
		return 1 + 2*is, measureOK
	case SubRootJNILocal, SubRootJavaFrame, SubRootThreadObj, SubRootJNIMonitor:
		sz := is + 4
		if !dv {
			sz = is + 8
		}
		if st := need(pos, sz); st != measureOK {
			return 0, st
		}
		return 1 + sz, measureOK
	case SubRootNativeStack, SubRootThreadBlock:
		if st := need(pos, is+4); st != measureOK {
			return 0, st
		}
		return 1 + is + 4, measureOK
	case SubRootUnknown, SubRootStickyClass, SubRootMonitorUsed, SubRootInternedString,
		SubRootFinalizing, SubRootDebugger, SubRootReferenceCleanup, SubRootVMInternal,
		SubRootUnreachable:
		if st := need(pos, is); st != measureOK {
			return 0, st
		}
		return 1 + is, measureOK
	default:
		return 0, measureBad
	}
}

// valueWidth returns the byte width of a value whose type byte is at buf[i],
// including the type byte itself.
func valueWidth(buf []byte, i, idSize int) (int, measureState) {
	if i >= len(buf) {
		return 0, measureNeedMore
	}
	t := buf[i]
	if t == TypeObject {
		return 1 + idSize, measureOK
	}
	w, ok := primSize[t]
	if !ok {
		return 0, measureBad
	}
	return 1 + int(w), measureOK
}

// ------------------------------------------------------------ node management

// node returns the dense index for a raw identifier, creating a placeholder node
// on demand so that forward references work.
func (p *Parser) node(id uint64) int32 {
	if id == 0 {
		return -1
	}
	if idx := p.snap.idmap.get(id); idx >= 0 {
		return idx
	}
	idx := int32(len(p.snap.IDs))
	p.snap.IDs = append(p.snap.IDs, id)
	p.snap.Kind = append(p.snap.Kind, KindUnknown)
	p.snap.ClassObjID = append(p.snap.ClassObjID, 0)
	p.snap.ClassIdx = append(p.snap.ClassIdx, -1)
	p.snap.Shallow = append(p.snap.Shallow, 0)
	p.snap.ArrLen = append(p.snap.ArrLen, 0)
	p.snap.ArrType = append(p.snap.ArrType, 0)
	p.snap.EdgeStart = append(p.snap.EdgeStart, 0)
	p.snap.EdgeLen = append(p.snap.EdgeLen, 0)
	p.snap.idmap.getOrInsert(id, idx)
	return idx
}

// define creates or completes a node for a defining record.
func (p *Parser) define(id uint64, kind ObjectKind, classObjID uint64, shallow uint32, arrLen uint32, arrType byte, c *Class) int32 {
	idx := p.node(id)
	if idx < 0 {
		return -1
	}
	p.snap.Kind[idx] = kind
	p.snap.ClassObjID[idx] = classObjID
	p.snap.Shallow[idx] = shallow
	p.snap.ArrLen[idx] = arrLen
	p.snap.ArrType[idx] = arrType
	if c != nil {
		ci := indexOfClass(p.snap.Classes, c)
		p.snap.ClassIdx[idx] = int32(ci)
		if kind == KindInstance {
			p.snap.Shallow[idx] = c.InstSize
		}
	}
	return idx
}
// resolvePrescan turns the raw class metadata from pass 1 into named classes
// with resolved node indices.
func (p *Parser) resolvePrescan() {
	if len(p.classByObjID) == 0 {
		p.warn("no CLASS_DUMP records found: the dump carries no type information")
	}
	classes := make([]*Class, 0, len(p.classByObjID))
	for _, c := range p.classByObjID {
		classes = append(classes, c)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i].ObjID < classes[j].ObjID })

	// Name resolution needs the string table from pass 1.
	usedStrings := make(map[uint64]string, len(p.strings))
	for _, c := range classes {
		if c.NameID == 0 {
			c.NameID = p.loadedClasses[c.ObjID]
		}
		if s, ok := p.strings[c.NameID]; ok {
			c.Name = s
			usedStrings[c.NameID] = s
		}
		for i := range c.Static {
			if s, ok := p.strings[c.Static[i].NameID]; ok {
				c.Static[i].Name = s
				usedStrings[c.Static[i].NameID] = s
			}
		}
		for i := range c.Declared {
			if s, ok := p.strings[c.Declared[i].NameID]; ok {
				c.Declared[i].Name = s
				usedStrings[c.Declared[i].NameID] = s
			}
		}
	}
	p.strings = usedStrings

	// Create a node for every class object so class indices are stable before
	// pass 2 runs.
	p.snap.Classes = make([]*Class, 0, len(classes))
	for _, c := range classes {
		if c.ObjID == 0 {
			// A class dump claiming identifier 0 means the stream was
			// desynchronised at some point; 0 is the null reference and can
			// never name an object.
			p.stats.ResyncWarnings++
			p.warn("ignoring a CLASS_DUMP with a null class identifier (stream desynchronised)")
			continue
		}
		idx := p.define(c.ObjID, KindClass, c.ObjID, uint32(p.opts.Platform.classObjShallow()), 0, 0, nil)
		c.Idx = idx
		p.snap.Classes = append(p.snap.Classes, c)
		p.classByObjID[c.ObjID] = c
	}
	for i, c := range p.snap.Classes {
		if c.Idx < 0 || int(c.Idx) >= len(p.snap.ClassIdx) {
			continue
		}
		p.snap.ClassIdx[c.Idx] = int32(i)
		c.sliceIdx = int32(i)
		if sup, ok := p.classByObjID[c.SuperID]; ok {
			c.SuperIdx = sup.Idx
		}
		if ld, ok := p.classByObjID[c.LoaderID]; ok {
			c.LoaderIdx = ld.Idx
		}
	}

	// Flatten the superclass chain: instance bodies are positional, so this is
	// required to decode them at all.
	for _, c := range p.snap.Classes {
		for i := range c.Declared {
			c.Declared[i].Skip = !p.opts.RawFields && isSyntheticArtField(c.Declared[i].Name)
		}
		for i := range c.Static {
			c.Static[i].Skip = !p.opts.RawFields && isSyntheticArtField(c.Static[i].Name)
		}
	}
	resolving := map[uint64]bool{}
	var flatten func(c *Class) []FieldInfo
	flatten = func(c *Class) []FieldInfo {
		if c.allDone {
			return c.AllInstance
		}
		if resolving[c.ObjID] {
			p.warn("class hierarchy cycle involving %s", c.Name)
			return nil
		}
		resolving[c.ObjID] = true
		var out []FieldInfo
		// ART writes an instance body as the concrete class's own fields first,
		// then its superclass's fields, with java.lang.Object's last. That
		// ordering is not documented in the format, and it is the opposite of
		// the superclass-first layout most reference parsers assume. It was
		// established empirically against real dumps: java.lang.Object carries a
		// synthetic field ("shadow$_klass_") whose value is the object's own
		// class pointer, and with the correct order that field lands in the
		// final slot of ~every instance body, while the wrong order scatters the
		// decoded references across unrelated types.
		out = append(out, c.Declared...)
		if sup, ok := p.classByObjID[c.SuperID]; ok && sup != c {
			out = append(out, flatten(sup)...)
		}
		delete(resolving, c.ObjID)
		c.AllInstance = out
		c.allDone = true
		return out
	}
	for _, c := range p.snap.Classes {
		flatten(c)
		// ART writes instanceSize as the real object size (object header plus the
		// declared fields, with alignment, excluding the synthetic
		// "shadow$_klass_" field). Predicting it from the descriptors is only an
		// approximation because ART's field-layout algorithm is not documented,
		// so this is recorded as a statistic rather than used as a verdict. The
		// real decode checks are stronger and mechanical: every instance body
		// must be tiled exactly by its descriptors (FieldSizeMismatch), and the
		// shadow field must resolve to the object's own class.
		expected := expectedInstanceSize(c.AllInstance, p.f.IDSize, p.opts.Platform)
		switch {
		case c.InstSize == 0 && expected > 0:
			c.InstSize = expected
		case expected != c.InstSize:
			p.stats.InstSizeMismatch++
		}
	}
	if p.stats.InstSizeMismatch > 0 {
		p.warn("%d of %d classes have an instanceSize that differs from the size predicted by their field descriptors; the recorded value is used for shallow sizes",
			p.stats.InstSizeMismatch, len(p.snap.Classes))
	}
}

func (p *Parser) finalize() {
	s := p.snap
	// Synthetic super-root: every GC root gets an edge from it, so the
	// dominator tree has a single entry point.
	super := int32(len(s.IDs))
	s.IDs = append(s.IDs, 0)
	s.Kind = append(s.Kind, KindSuperRoot)
	s.ClassObjID = append(s.ClassObjID, 0)
	s.ClassIdx = append(s.ClassIdx, -1)
	s.Shallow = append(s.Shallow, 0)
	s.ArrLen = append(s.ArrLen, 0)
	s.ArrType = append(s.ArrType, 0)
	s.EdgeStart = append(s.EdgeStart, int32(len(s.EdgeTo)))
	s.EdgeLen = append(s.EdgeLen, 0)
	s.SuperIdx = super
	seen := map[int32]bool{}
	to := make([]int32, 0, len(s.Roots))
	for _, r := range s.Roots {
		if r.Node < 0 || r.Node == super {
			continue
		}
		to = append(to, r.Node)
		if !seen[r.Node] {
			seen[r.Node] = true
		}
	}
	s.EdgeTo = append(s.EdgeTo, to...)
	s.EdgeLen[super] = int32(len(to))
	if p.opts.KeepFieldOrdinals {
		for range to {
			s.EdgeField = append(s.EdgeField, 0)
		}
	}
	s.N = len(s.IDs)

	// Root kinds per node, strongest first, used for report attribution.
	p.stats.Nodes = s.N
	p.stats.Edges = len(s.EdgeTo)

	// Merge pass counters into the reported stats.
	p.stats.Records = p.recCounts
	p.stats.HeapSubs = p.subCounts
	for name := range p.heapsSeen {
		p.stats.Heaps = append(p.stats.Heaps, name)
	}
	sort.Strings(p.stats.Heaps)
	p.stats.Strings = len(p.strings)
	p.stats.LoadClass = len(p.loadedClasses)
	for _, n := range s.Kind {
		if n == KindUnknown {
			p.stats.UndefinedNodes++
		}
	}
}
