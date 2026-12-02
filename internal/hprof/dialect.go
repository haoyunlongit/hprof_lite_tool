package hprof

// This file describes the *structural dialects* of the HPROF family. Three
// dialects exist in practice, and a real-world tool must handle all of them:
//
//  1. HotSpot / standard (1.0.1, 1.0.2, and Android dumps produced by
//     hprof-conv or recover-then-convert pipelines):
//     record = u1 tag, u4 timeDelta, u4 length
//     heap sub-records carry a stack-trace serial; CLASS_DUMP carries
//     classloader / signers / protectionDomain / 2 reserved ids;
//     LOAD_CLASS body = u4 serial, id, u4 traceSerial, id.
//
//  2. Dalvik/ART "1.0.3 short" dialect, as written by Android's
//     Debug.dumpHprofData before and, in practice, still uploaded by clients:
//     record = u1 tag, u2 length          (no time delta)
//     except heap dump records:            u1 tag, u4 length
//     LOAD_CLASS body = id classObj, id className        (2 u4 shorter)
//     heap sub-records omit the stack-trace serial;
//     CLASS_DUMP omits classloader/signers/domain/reserved.
//     This is the dialect the Android "recover_oomdump"-style converters
//     translate into dialect 1 before MAT can open it.
//
//  3. Both of the above occur in big-endian and little-endian variants. The
//     canonical writers are big-endian (Java DataOutputStream semantics and
//     hprof-conv both emit big-endian), while several in-process writers and
//     third-party tools emit little-endian. The identifier size (4 or 8) is
//     also read from the header.
//
// Because dialect and byte order are not reliably implied by the version
// string (a recovered 1.0.3 file keeps the 1.0.3 string but uses dialect 1),
// the parser *detects* the combination by trial-walking the first records and
// scoring them. See detect.go.

type dialect uint8

const (
	// dialectStd is the standard layout: tag + u4 timeDelta + u4 length, heap
	// sub-records include a stack trace serial.
	dialectStd dialect = iota
	// dialectDalvikShort is the Android 1.0.3 layout: tag + u2 length (u4 for
	// heap dump records), no time delta, heap sub-records without the stack
	// trace serial.
	dialectDalvikShort
)

// format is the complete structural description of a dump, as detected from
// its header and first records.
type format struct {
	Version  string
	IDSize   int
	Order    orderName
	Dialect  dialect
	HasStamp bool
	// PrimArrayHasData reports whether PRIMITIVE_ARRAY_DUMP records carry their
	// element bytes. Android device dumps routinely strip them: the writer emits
	// id + element count + element type and nothing else, which is why the
	// standard Android recovery tools have to synthesise zeroed data before MAT
	// will open the result. The element count is still present, so sizes remain
	// exact.
	PrimArrayHasData bool
	// Score is the fraction of records that validated during detection.
	Score float64
}

type orderName string

const (
	orderBig    orderName = "big-endian"
	orderLittle orderName = "little-endian"
)

// expected LoadClass body length for a dialect.
func (f format) loadClassLen() int {
	if f.Dialect == dialectDalvikShort {
		return 2 * f.IDSize
	}
	return 2*f.IDSize + 8
}

func (f format) String() string {
	name := "standard"
	if f.Dialect == dialectDalvikShort {
		name = "dalvik-1.0.3-short"
	}
	stamp := "no timestamp"
	if f.HasStamp {
		stamp = "u8 timestamp"
	}
	prim := "prim-array-data"
	if !f.PrimArrayHasData {
		prim = "prim-array-stripped"
	}
	return f.Version + "/" + string(f.Order) + "/" + name + "/idSize=" + itoa(f.IDSize) + "/" + stamp + "/" + prim
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// recordHeaderLen returns how many bytes follow the tag byte. In the Dalvik
// dialect only the tags the dialect defines use the short form; anything else
// falls back to the standard 9-byte header, matching the reference Android
// converters so that an unexpected record does not desynchronise the walk.
func (f format) recordHeaderLen(tag byte) int {
	if f.Dialect == dialectDalvikShort {
		switch tag {
		case TagHeapDump, TagHeapDumpSegment:
			return 4
		case TagStringUTF8, TagLoadClass, TagHeapDumpEnd, TagUnloadClass,
			TagStartThread, TagEndThread:
			return 2
		}
	}
	return 8
}

// interpretHeader decodes the bytes that follow a tag byte into a record body
// length. hdr must hold at least recordHeaderLen(tag) bytes.
//
// For the Dalvik dialect, tags that the dialect does not define (stack frames,
// CPU samples, ...) are assumed to use the 9-byte standard header, matching the
// behaviour of the reference Android converters. This keeps the parser walking
// instead of failing on an unknown record.
func (f format) interpretHeader(tag byte, hdr []byte) (length uint32, n int, err error) {
	o := orderOf(string(f.Order))
	switch f.Dialect {
	case dialectDalvikShort:
		switch tag {
		case TagHeapDump, TagHeapDumpSegment:
			if len(hdr) < 4 {
				return 0, 0, ErrTruncated
			}
			return o.Uint32(hdr[0:4]), 4, nil
		case TagStringUTF8, TagLoadClass, TagHeapDumpEnd, TagUnloadClass,
			TagStartThread, TagEndThread:
			if len(hdr) < 2 {
				return 0, 0, ErrTruncated
			}
			return uint32(o.Uint16(hdr[0:2])), 2, nil
		default:
			if len(hdr) < 8 {
				return 0, 0, ErrTruncated
			}
			return o.Uint32(hdr[4:8]), 8, nil
		}
	default:
		if len(hdr) < 8 {
			return 0, 0, ErrTruncated
		}
		return o.Uint32(hdr[4:8]), 8, nil
	}
}
