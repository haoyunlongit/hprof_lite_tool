package hprof

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// This file builds HPROF dumps from scratch. Beyond covering formats that no
// sample on this machine happens to use (little-endian, HotSpot flavour), it
// pins down the properties the analyser depends on: sub-records that straddle
// segment boundaries, stripped primitive array payloads, and the exact position
// of an object's class pointer inside an instance body.

type enc struct {
	f   format
	buf bytes.Buffer
}

func (e *enc) order() binary.ByteOrder { return orderOf(string(e.f.Order)) }
func (e *enc) u1(v byte)                { e.buf.WriteByte(v) }
func (e *enc) u2(v uint16)              { var t [2]byte; e.order().PutUint16(t[:], v); e.buf.Write(t[:]) }
func (e *enc) u4(v uint32)              { var t [4]byte; e.order().PutUint32(t[:], v); e.buf.Write(t[:]) }
func (e *enc) u8(v uint64)              { var t [8]byte; e.order().PutUint64(t[:], v); e.buf.Write(t[:]) }
func (e *enc) zeros(n int)              { e.buf.Write(make([]byte, n)) }
func (e *enc) id(v uint64) {
	if e.f.IDSize == 4 {
		e.u4(uint32(v))
		return
	}
	e.u8(v)
}

func encBytes(f format, fn func(e *enc)) []byte {
	e := &enc{f: f}
	fn(e)
	return e.buf.Bytes()
}

// topRecord wraps a body in a top-level record header, honouring each
// dialect's length convention.
func topRecord(f format, tag byte, body []byte) []byte {
	return encBytes(f, func(e *enc) {
		e.u1(tag)
		if f.Dialect == dialectDalvikShort {
			if tag == TagHeapDump || tag == TagHeapDumpSegment {
				e.u4(uint32(len(body)))
			} else {
				e.u2(uint16(len(body)))
			}
		} else {
			e.u4(0) // time delta
			e.u4(uint32(len(body)))
		}
		e.buf.Write(body)
	})
}

func strRecord(f format, id uint64, s string) []byte {
	return topRecord(f, TagStringUTF8, encBytes(f, func(e *enc) {
		e.id(id)
		e.buf.WriteString(s)
	}))
}

func loadClassRecord(f format, classObj, nameID uint64) []byte {
	return topRecord(f, TagLoadClass, encBytes(f, func(e *enc) {
		if f.Dialect != dialectDalvikShort {
			e.u4(1) // class serial
		}
		e.id(classObj)
		if f.Dialect != dialectDalvikShort {
			e.u4(0) // stack trace serial
		}
		e.id(nameID)
	}))
}

// ------------------------------------------------------------------ fixture

// fixture is the synthetic heap used by the tests:
//
//	class Cache { static Object[] items; }   <- the "leak" holder
//	class Item  { int value; }               <- 3 instances
//
// Cache is a GC root (sticky class) and its static field points at the array,
// so reaching an Item requires exactly the chain
// Cache.items -> Object[] -> Item. That gives the analyser a known answer.
type fixture struct {
	objClass, cacheClass, itemClass uint64
	itemsArray                      uint64
	items                           []uint64
	itemSize, cacheSize, objectSize uint32
}

const (
	fxStrObj        = 0x1000
	fxStrCache      = 0x1001
	fxStrItem       = 0x1002
	fxStrCacheItems = 0x1003
	fxStrItemValue  = 0x1004

	fxObjClass   = 0x2000
	fxCacheClass = 0x2001
	fxItemClass  = 0x2002

	fxItemsArray = 0x3000
	fxFirstItem  = 0x4000
	fxItemCount  = 3
)

func newFixture() fixture {
	fx := fixture{
		objClass: fxObjClass, cacheClass: fxCacheClass, itemClass: fxItemClass,
		itemsArray: fxItemsArray,
		objectSize: 8, // ART object header: klass + monitor
		cacheSize:  8, // header + the static reference lives on the class object
		itemSize:   8 + 4,
	}
	for i := 0; i < fxItemCount; i++ {
		fx.items = append(fx.items, fxFirstItem+uint64(i))
	}
	return fx
}

// buildDump serialises the fixture. segmentSize splits the heap sub-records so
// that records straddle segment boundaries; pass 0 for one unsplit segment.
func buildDump(f format, fx fixture, segmentSize int, arrayStaticValue uint64) []byte {
	var out bytes.Buffer
	out.WriteString(f.Version)
	out.WriteByte(0)
	out.Write(encBytes(f, func(e *enc) {
		e.u4(uint32(f.IDSize))
		if f.HasStamp {
			e.u8(1)
		}
	}))
	out.Write(strRecord(f, fxStrObj, "java/lang/Object"))
	out.Write(strRecord(f, fxStrCache, "com/example/Cache"))
	out.Write(strRecord(f, fxStrItem, "com/example/Item"))
	out.Write(strRecord(f, fxStrCacheItems, "items"))
	out.Write(strRecord(f, fxStrItemValue, "value"))
	out.Write(loadClassRecord(f, fx.objClass, fxStrObj))
	out.Write(loadClassRecord(f, fx.cacheClass, fxStrCache))
	out.Write(loadClassRecord(f, fx.itemClass, fxStrItem))

	heap := encBytes(f, func(e *enc) {
		// java.lang.Object: no fields of its own.
		e.u1(SubClassDump)
		e.id(fx.objClass)
		if f.Dialect != dialectDalvikShort {
			e.u4(0)
		}
		e.id(0) // super
		if f.Dialect != dialectDalvikShort {
			e.zeros(5 * f.IDSize) // loader, signers, protection domain, 2 reserved
		}
		e.u4(fx.objectSize)
		if f.Dialect != dialectDalvikShort {
			e.u2(0)
		}
		e.u2(0) // static fields
		e.u2(0) // instance fields
		// Cache: one static object reference, whose value is the item array.
		e.u1(SubClassDump)
		e.id(fx.cacheClass)
		if f.Dialect != dialectDalvikShort {
			e.u4(0)
		}
		e.id(fx.objClass)
		if f.Dialect != dialectDalvikShort {
			e.zeros(5 * f.IDSize)
		}
		e.u4(fx.cacheSize)
		if f.Dialect != dialectDalvikShort {
			e.u2(0)
		}
		e.u2(1) // one static field
		e.id(fxStrCacheItems)
		e.u1(TypeObject)
		e.id(arrayStaticValue)
		e.u2(0) // no instance fields
		// Item: one int field.
		e.u1(SubClassDump)
		e.id(fx.itemClass)
		if f.Dialect != dialectDalvikShort {
			e.u4(0)
		}
		e.id(fx.objClass)
		if f.Dialect != dialectDalvikShort {
			e.zeros(5 * f.IDSize)
		}
		e.u4(fx.itemSize)
		if f.Dialect != dialectDalvikShort {
			e.u2(0)
		}
		e.u2(0)
		e.u2(1)
		e.id(fxStrItemValue)
		e.u1(TypeInt)
		// GC roots: the three class objects are sticky-class roots.
		for _, cls := range []uint64{fx.objClass, fx.cacheClass, fx.itemClass} {
			e.u1(SubRootStickyClass)
			e.id(cls)
		}
		// The array.
		e.u1(SubObjArrayDump)
		e.id(fx.itemsArray)
		if f.Dialect != dialectDalvikShort {
			e.u4(0)
		}
		e.u4(uint32(len(fx.items)))
		e.id(fx.objClass)
		for _, it := range fx.items {
			e.id(it)
		}
		// The items. The body holds the class's own fields first and the
		// inherited class pointer last, matching ART.
		for _, it := range fx.items {
			e.u1(SubInstanceDump)
			e.id(it)
			if f.Dialect != dialectDalvikShort {
				e.u4(0)
			}
			e.id(fx.itemClass)
			e.u4(4)
			e.u4(7) // the int field
		}
		// A primitive array exercises the stripped-payload dialect.
		e.u1(SubPrimArrayDump)
		e.id(0x5000)
		if f.Dialect != dialectDalvikShort {
			e.u4(0)
		}
		e.u4(4)
		e.u1(TypeInt)
		if f.PrimArrayHasData {
			e.zeros(16)
		}
	})

	if segmentSize <= 0 {
		out.Write(topRecord(f, TagHeapDumpSegment, heap))
	} else {
		for len(heap) > 0 {
			n := segmentSize
			if n > len(heap) {
				n = len(heap)
			}
			out.Write(topRecord(f, TagHeapDumpSegment, heap[:n]))
			heap = heap[n:]
		}
	}
	out.Write(topRecord(f, TagHeapDumpEnd, nil))
	return out.Bytes()
}

var syntheticFormats = []format{
	{Version: Version102, IDSize: 4, Order: orderBig, Dialect: dialectStd, HasStamp: true, PrimArrayHasData: true},
	{Version: Version102, IDSize: 4, Order: orderLittle, Dialect: dialectStd, HasStamp: true, PrimArrayHasData: true},
	{Version: Version102, IDSize: 8, Order: orderBig, Dialect: dialectStd, HasStamp: true, PrimArrayHasData: true},
	{Version: Version101, IDSize: 4, Order: orderLittle, Dialect: dialectStd, PrimArrayHasData: true},
	{Version: Version103, IDSize: 4, Order: orderBig, Dialect: dialectDalvikShort, PrimArrayHasData: false},
	{Version: Version103, IDSize: 4, Order: orderLittle, Dialect: dialectDalvikShort, PrimArrayHasData: false},
	{Version: Version103, IDSize: 4, Order: orderBig, Dialect: dialectDalvikShort, PrimArrayHasData: true},
}

// TestSyntheticRoundTrip parses the fixture in every supported encoding and
// checks detection plus the analysis answers.
func TestSyntheticRoundTrip(t *testing.T) {
	fx := newFixture()
	for _, want := range syntheticFormats {
		data := buildDump(want, fx, 97, fx.itemsArray) // 97 bytes: cuts every record
		t.Run(want.String(), func(t *testing.T) {
			got, err := detectFormat(&bytesInput{data: data, nm: "synthetic"}, DefaultOptions())
			if err != nil {
				t.Fatalf("detect: %v", err)
			}
			if got.IDSize != want.IDSize || got.Order != want.Order ||
				got.Dialect != want.Dialect || got.HasStamp != want.HasStamp {
				t.Fatalf("detected %s, want %s", got.String(), want.String())
			}
			if got.PrimArrayHasData != want.PrimArrayHasData {
				t.Errorf("detected primArrayHasData=%v, want %v", got.PrimArrayHasData, want.PrimArrayHasData)
			}
			s, err := ParseBytes(data, "synthetic", DefaultOptions())
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			st := s.Stats()
			if st.ResyncWarnings != 0 {
				t.Errorf("%d recoveries while parsing a record-spanning dump", st.ResyncWarnings)
			}
			if st.FieldSizeMismatch != 0 {
				t.Errorf("%d instance bodies were not tiled exactly", st.FieldSizeMismatch)
			}
			if got := st.HeapSubs[SubInstanceDump]; got != int64(fxItemCount) {
				t.Errorf("decoded %d instances, want %d", got, fxItemCount)
			}

			a := Analyze(s)
			arr := s.NodeOf(fxItemsArray)
			if arr < 0 {
				t.Fatal("the array was lost")
			}
			// The array dominates every Item, and its retained size is its own
			// shallow size plus theirs.
			wantRetained := uint64(s.Shallow[arr])
			for _, id := range fx.items {
				n := s.NodeOf(id)
				if n < 0 {
					t.Fatalf("item 0x%x was lost", id)
				}
				wantRetained += uint64(s.Shallow[n])
				if a.IDom[n] != arr {
					t.Errorf("item 0x%x dominated by node %d, want the array %d", id, a.IDom[n], arr)
				}
				if !a.Reachable[n] {
					t.Errorf("item 0x%x is not reachable", id)
				}
			}
			if a.Retained[arr] != wantRetained {
				t.Errorf("array retained %d, want %d", a.Retained[arr], wantRetained)
			}
			// The reference chain to an Item must run through the array and be
			// named after the field that holds it.
			p := a.ShortestRootPath(s.NodeOf(fx.items[0]), false, 32)
			if !p.Found {
				t.Fatal("item is unreachable from every root")
			}
			if len(p.Steps) != 3 {
				t.Fatalf("chain has %d steps, want 3: %s", len(p.Steps), PathString(p))
			}
			if p.Steps[0].Field != "items" {
				t.Errorf("chain starts with field %q, want \"items\": %s", p.Steps[0].Field, PathString(p))
			}
			if p.Steps[1].Field != "[]" {
				t.Errorf("second hop is %q, want an array element: %s", p.Steps[1].Field, PathString(p))
			}
		})
	}
}

// TestSyntheticUnrootedArrayIsGarbage checks the negative case: with the static
// field nulled out, the array and its items must be reported as unreachable
// rather than as leaks.
func TestSyntheticUnrootedArrayIsGarbage(t *testing.T) {
	f := syntheticFormats[0]
	fx := newFixture()
	data := buildDump(f, fx, 0, 0) // static field value 0: nothing holds the array
	s, err := ParseBytes(data, "synthetic", DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	a := Analyze(s)
	for _, id := range append(fx.items, fx.itemsArray) {
		n := s.NodeOf(id)
		if n < 0 {
			t.Fatalf("object 0x%x missing", id)
		}
		if a.Reachable[n] {
			t.Errorf("object 0x%x should be unreachable", id)
		}
	}
	if a.UnreachableObjects == 0 {
		t.Error("unreachable objects were not counted")
	}
	p := a.ShortestRootPath(s.NodeOf(fx.items[0]), false, 32)
	if p.Found {
		t.Errorf("unreachable object reported a root chain: %s", PathString(p))
	}
}
