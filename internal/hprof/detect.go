package hprof

import (
	"bytes"
	"fmt"
	"os"
	"unicode/utf8"
)

// detectPrefixSize is how much of the head of the dump is used for dialect
// detection. It has to be big enough to cover the string and class records that
// precede the first heap dump segment, because the sub-record layout is scored
// by actually decoding them.
const detectPrefixSize = 32 << 20

// knownRecordTag reports whether tag is a defined top-level record.
func knownRecordTag(tag byte) bool {
	switch tag {
	case TagStringUTF8, TagLoadClass, TagUnloadClass, TagStackFrame, TagStackTrace,
		TagAllocSites, TagHeapSummary, TagStartThread, TagEndThread, TagHeapDump,
		TagCPUSamples, TagControlSettings, TagHeapDumpSegment, TagHeapDumpEnd:
		return true
	}
	return false
}

// detectFormat determines byte order, dialect, identifier size and whether a
// timestamp follows the header by walking the first records under every
// candidate interpretation and keeping the one that validates best.
//
// This is deliberately empirical: the version banner is not a reliable
// indicator. Android's recovery tooling rewrites a "JAVA PROFILE 1.0.3" banner
// onto a standard-layout body, and hprof-conv emits big-endian while several
// in-process writers emit little-endian.
func detectFormat(in input, opts Options) (format, error) {
	head, _, err := readHead(in, detectPrefixSize)
	if err != nil {
		return format{}, err
	}
	if len(head) < 32 {
		return format{}, fmt.Errorf("hprof: %s: file too small (%d bytes) to be a heap dump", in.name(), len(head))
	}
	if !looksLikeVersion(head) {
		return format{}, fmt.Errorf("hprof: %s: not an HPROF dump (expected a \"JAVA PROFILE\" banner, got %q)",
			in.name(), string(head[:min(24, len(head))]))
	}
	nul := bytes.IndexByte(head, 0)
	if nul < 0 || nul > 64 {
		return format{}, fmt.Errorf("hprof: %s: unterminated version banner", in.name())
	}
	version := string(head[:nul])
	idOff := nul + 1
	if idOff+4 > len(head) {
		return format{}, fmt.Errorf("hprof: %s: header truncated before idSize", in.name())
	}
	raw := head[idOff : idOff+4]
	leID := int(le.Uint32(raw))
	beID := int(be.Uint32(raw))

	type cand struct {
		order orderName
		idLen int
	}
	var cands []cand
	if leID == 4 || leID == 8 {
		cands = append(cands, cand{orderLittle, leID})
	}
	if beID == 4 || beID == 8 {
		cands = append(cands, cand{orderBig, beID})
	}
	if len(cands) == 0 {
		return format{}, fmt.Errorf("hprof: %s: implausible identifier size (raw % x): neither %d nor %d is a valid id size",
			in.name(), raw, leID, beID)
	}

	best := format{}
	bestScore := -1.0
	bestSub := -1
	var tried []string
	for _, c := range cands {
		for _, d := range []dialect{dialectStd, dialectDalvikShort} {
			for _, stamp := range []bool{false, true} {
				// The standard dialect always carries primitive array payloads;
				// the Android short dialect may have them stripped, and there is
				// no flag in the file that says so. Both are tried and scored by
				// how much of the heap stream actually decodes.
				prims := []bool{true}
				if d == dialectDalvikShort {
					prims = []bool{true, false}
				}
				for _, prim := range prims {
					f := format{Version: version, IDSize: c.idLen, Order: c.order, Dialect: d,
						HasStamp: stamp, PrimArrayHasData: prim}
					score, sub, note := scoreCandidate(head, f)
					tried = append(tried, fmt.Sprintf("%s/idSize=%d/%s/stamp=%v/primData=%v: %.3f sub-records=%d %s",
						c.order, c.idLen, dialectName(d), stamp, prim, score, sub, note))
					if score > bestScore || (score == bestScore && sub > bestSub) {
						bestScore, bestSub, best = score, sub, f
					}
				}
			}
		}
	}
	if bestScore <= 0 {
		return format{}, fmt.Errorf("hprof: %s: could not determine dump structure; candidates tried:\n  %s",
			in.name(), joinLines(tried))
	}
	best.Score = bestScore
	if os.Getenv("HPROF_TRACE") != "" {
		fmt.Fprintf(os.Stderr, "[hprof] format candidates for %s:\n  %s\n[hprof] chose %s (score %.3f, %d sub-records)\n",
			in.name(), joinLines(tried), best.String(), bestScore, bestSub)
	}
	return best, nil
}

func dialectName(d dialect) string {
	if d == dialectDalvikShort {
		return "dalvik-short"
	}
	return "std"
}

func joinLines(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += "\n  "
		}
		out += x
	}
	return out
}

// scoreCandidate walks the top-level records of head under format f and, as a
// tie-breaker that is specific to the Android dialects, decodes the heap
// sub-records it finds. Returns (topLevelScore, subRecordsDecoded, note).
func scoreCandidate(head []byte, f format) (float64, int, string) {
	const maxProbe = 4000
	start := bytes.IndexByte(head, 0) + 1 + 4
	if f.HasStamp {
		start += 8
	}
	if start >= len(head) {
		return 0, 0, "header past end of probe"
	}
	pos := start
	valid, walked := 0, 0
	stringsSeen := 0
	for walked < maxProbe && pos < len(head) {
		tag := head[pos]
		if !knownRecordTag(tag) {
			break
		}
		hl := f.recordHeaderLen(tag)
		if pos+1+hl > len(head) {
			break // out of probe data, not a failure
		}
		length, n, err := f.interpretHeader(tag, head[pos+1:])
		if err != nil {
			break
		}
		body := pos + 1 + n
		end := body + int(length)
		if length > 1<<28 {
			return 0, 0, fmt.Sprintf("absurd record length %d at %d", length, pos)
		}
		if end > len(head) {
			// The record runs past the probe window: stop, this is normal for
			// a large heap dump segment near the end of the window.
			break
		}
		if !validateRecord(tag, f, head[body:end]) {
			return float64(valid) / float64(walked+1), 0, fmt.Sprintf("invalid %s at %d", RecordTagName(tag), pos)
		}
		if tag == TagStringUTF8 {
			stringsSeen++
		}
		valid++
		walked++
		pos = end
	}
	if walked == 0 {
		return 0, 0, "no records walked"
	}
	sub := scoreHeapStream(head, f)
	score := float64(valid) / float64(walked)
	// A walk that saw a healthy number of string records and ended exactly on
	// the probe boundary is strongly right; prefer it on ties.
	if score == 1.0 && stringsSeen > 0 {
		score = 1.0 + float64(walked)/float64(maxProbe)
	}
	return score, sub, fmt.Sprintf("walked %d records, %d heap sub-records", walked, sub)
}

// scoreHeapStream concatenates the heap dump bodies found in head and decodes
// them with the real sub-record parser, returning how many records came out
// before the stream stopped making sense. This is what distinguishes a dump
// whose primitive arrays carry their payload from one where Android stripped
// them: the wrong choice desynchronises within a handful of records.
func scoreHeapStream(head []byte, f format) int {
	// The sample must be large enough to reach the first primitive array: the
	// opening heap segments of an Android dump are almost entirely GC roots, so
	// a small sample cannot distinguish a stripped payload from a present one.
	bodies := collectHeapBodies(head, f, 8<<20)
	if len(bodies) == 0 {
		return 0
	}
	sc := &Parser{
		opts:          DefaultOptions(),
		f:             f,
		probe:         true,
		warned:        map[string]bool{},
		recCounts:     map[byte]int64{},
		subCounts:     map[byte]int64{},
		strings:       map[uint64]string{},
		classByObjID:  map[uint64]*Class{},
		loadedClasses: map[uint64]uint64{},
		stats:         newParseStats("probe"),
	}
	sc.snap = &Snapshot{idmap: newIDMap(1024), classByObjID: sc.classByObjID}
	_, records, _ := sc.parseSubRecords(bodies, passPrescan)
	return records
}

// collectHeapBodies walks the top-level records in head and concatenates heap
// dump segment bodies until want bytes are gathered.
func collectHeapBodies(head []byte, f format, want int) []byte {
	o := orderOf(string(f.Order))
	start := bytes.IndexByte(head, 0) + 1 + 4
	if f.HasStamp {
		start += 8
	}
	pos := start
	var out []byte
	for pos < len(head) && len(out) < want {
		tag := head[pos]
		if !knownRecordTag(tag) {
			break
		}
		hl := f.recordHeaderLen(tag)
		if pos+1+hl > len(head) {
			break
		}
		length, n, err := f.interpretHeader(tag, head[pos+1:])
		if err != nil {
			break
		}
		body := pos + 1 + n
		end := body + int(length)
		if end > len(head) {
			break
		}
		if tag == TagHeapDump || tag == TagHeapDumpSegment {
			take := int(length)
			if len(out)+take > want {
				take = want - len(out)
			}
			if take > 0 {
				out = append(out, head[body:body+take]...)
			}
		}
		pos = end
		_ = o
	}
	return out
}

// validateRecord is the dialect discriminator: every record that this function
// accepts must satisfy a structural invariant that the wrong dialect violates.
func validateRecord(tag byte, f format, body []byte) bool {
	switch tag {
	case TagStringUTF8:
		if len(body) < f.IDSize || len(body) == f.IDSize {
			return false
		}
		// Identifier must be non-zero and the name must be valid UTF-8 without
		// control characters (class names, field names, method names).
		id := readIDFromBytes(body, f)
		if id == 0 {
			return false
		}
		s := body[f.IDSize:]
		if !utf8.Valid(s) {
			return false
		}
		for _, b := range s {
			if b < 0x20 || b == 0x7f {
				return false
			}
		}
		return true
	case TagLoadClass:
		// Exact length is one of the strongest discriminators available.
		return len(body) == f.loadClassLen()
	case TagHeapDumpEnd:
		return len(body) == 0
	case TagHeapDump, TagHeapDumpSegment:
		return len(body) > 0
	case TagUnloadClass:
		return len(body) == 4
	case TagStackFrame:
		if f.Dialect == dialectDalvikShort {
			return true
		}
		return len(body) == 2*f.IDSize+8
	case TagStackTrace:
		if len(body) < 8 {
			return false
		}
		nf := orderOf(string(f.Order)).Uint32(body[8:12])
		return int(nf) == (len(body)-12)/f.IDSize
	default:
		// Unknown-but-defined tags carry no invariant we can check.
		return true
	}
}

func readIDFromBytes(b []byte, f format) uint64 {
	o := orderOf(string(f.Order))
	if f.IDSize == 4 {
		return uint64(o.Uint32(b))
	}
	return o.Uint64(b)
}
