package hprof

import "sort"

// Options controls parsing and size modelling.
type Options struct {
	// Platform selects object-layout constants used for array shallow sizes.
	Platform Platform
	// Tolerant keeps whatever was parsed when the dump ends mid-structure
	// instead of failing. Real OOM dumps are often truncated.
	Tolerant bool
	// KeepFieldOrdinals records, for every reference, which field of the source
	// object it came from. This is what makes reference chains readable
	// ("Holder.cache -> ArrayList.elementData -> Model[]"); it costs 4 bytes per
	// edge, so it can be turned off for very large dumps.
	KeepFieldOrdinals bool
	// MaxInlineBody is the largest record body buffered in memory. Larger heap
	// dump segments are parsed as a stream instead.
	MaxInlineBody int64
	// RawFields keeps ART's synthetic bookkeeping fields ("shadow$_klass_",
	// "$staticOverhead") in the reference graph. Leaving them in creates
	// meaningless hops in every reference chain, so the default is to drop
	// them, as Eclipse MAT does. Turn this on when you want to see the graph
	// byte-for-byte as the writer emitted it.
	RawFields bool
}

// DefaultOptions returns the recommended configuration for Android dumps.
func DefaultOptions() Options {
	return Options{
		Platform:          PlatformAndroid,
		Tolerant:          true,
		KeepFieldOrdinals: true,
		MaxInlineBody:     8 << 20,
	}
}

// Root is one GC root entry from a heap dump.
type Root struct {
	Node         int32
	Tag          byte
	ThreadSerial uint32
	FrameDepth   uint32
}

// FieldInfo describes one field of a class.
type FieldInfo struct {
	NameID uint64
	Name   string
	Type   byte
	Size   uint32
	// Skip marks ART bookkeeping fields that look like references but are not:
	// "shadow$_klass_" is how ART's writer represents the object header's class
	// pointer as if it were an instance field, and "$staticOverhead" is the
	// linker's static-area padding. Following them produces chains like
	// "ArrayList.shadow$_klass_ -> Object[]" that mean nothing, so they are
	// dropped from the reference graph (Eclipse MAT does the same).
	Skip bool
}

// Class is the analysing view of a CLASS_DUMP record.
type Class struct {
	ObjID    uint64
	NameID   uint64
	Name     string
	SuperID  uint64
	LoaderID uint64
	InstSize uint32

	// Declared instance fields, in CLASS_DUMP order.
	Declared []FieldInfo
	// Static fields, in CLASS_DUMP order.
	Static []FieldInfo

	// Resolved references into the snapshot.
	Idx       int32 // node index of this class object, -1 when absent
	SuperIdx  int32
	LoaderIdx int32
	// AllInstance is the flattened field list of the whole superclass chain,
	// superclass first. HPROF instance bodies are positional, so this is
	// mandatory to decode them at all.
	AllInstance []FieldInfo
	allDone     bool
	// sliceIdx is this class's position in Snapshot.Classes.
	sliceIdx int32

	// Aggregates filled in by Analyze.
	Count       int64
	ShallowSum  uint64
	RetainedSum uint64
	RetainedCnt int64
}

// IsArray reports whether this class describes an array type.
func (c *Class) IsArray() bool { return len(c.Name) > 0 && c.Name[0] == '[' }

// ParseStats records what the parser saw. It doubles as a format-verification
// report: mismatches here are how you detect that a dump is unusual.
type ParseStats struct {
	Path      string
	Version   string
	IDSize    int
	Timestamp uint64
	FileSize  int64
	Gzipped   bool
	// GzSize is the decompressed size when the input was gzip, -1 otherwise.
	GzSize int64

	Records    map[byte]int64
	HeapSubs   map[byte]int64
	Strings    int
	LoadClass  int
	StackTraces int
	StackFrames int

	Nodes            int
	Edges            int
	UndefinedNodes   int
	UnknownSizeNodes int
	// FieldSizeMismatch counts instances whose declared nbytes did not match the
	// size implied by the class's field descriptors.
	FieldSizeMismatch int
	// InstSizeMismatch counts classes whose CLASS_DUMP instanceSize did not
	// match the sum of the flattened field sizes.
	InstSizeMismatch int
	// ResyncWarnings counts places where the parser had to recover.
	ResyncWarnings int

	// Heaps lists the heap names declared by Android HEAP_DUMP_INFO records
	// (app, image, zygote, ...). Empty for non-Android dumps.
	Heaps []string

	Truncated bool
	Warnings  []string
}

func newParseStats(path string) ParseStats {
	return ParseStats{
		Path:     path,
		Records:  map[byte]int64{},
		HeapSubs: map[byte]int64{},
		GzSize:   -1,
	}
}

// DetectedFileFormat records how the dump turned out to be encoded. It is worth
// surfacing because Android dumps differ from HotSpot dumps in ways that change
// what an analysis can conclude.
type DetectedFileFormat struct {
	Version        string  `json:"version"`
	ByteOrder      string  `json:"byte_order"`
	Dialect        string  `json:"dialect"`
	IDSize         int     `json:"id_size"`
	HasTimestamp   bool    `json:"has_timestamp"`
	DetectionScore float64 `json:"detection_score"`
}

// Snapshot is a fully parsed heap dump: the reference graph plus metadata.
type Snapshot struct {
	Path string
	Opts Options
	// ParseTimeMS is wall-clock parse time, useful for capacity planning.
	ParseTimeMS int64
	// Detected describes the encoding that was auto-detected.
	Detected DetectedFileFormat

	// N is the node count, including the synthetic super-root at SuperIdx.
	N        int
	SuperIdx int32

	// IDs holds the HPROF identifier of each node.
	IDs []uint64
	// Kind classifies each node.
	Kind []ObjectKind
	// ClassObjID is the raw class identifier of each node.
	ClassObjID []uint64
	// ClassIdx indexes Classes, or -1 when the class is unknown.
	ClassIdx []int32
	// Shallow is the shallow (per-object) size in bytes.
	Shallow []uint32
	// ArrLen is the element count for array nodes.
	ArrLen []uint32
	// ArrType is the element type code for PRIM_ARRAY nodes.
	ArrType []byte

	// Edges are stored as per-node (start, len) windows into EdgeTo. Building
	// them this way keeps forward references and out-of-order definitions
	// correct, which a single CSR offset array cannot express.
	EdgeStart []int32
	EdgeLen   []int32
	EdgeTo    []int32
	// EdgeField is the ordinal (+1) of the field that produced each edge within
	// the source object's field table; 0 means "array element" or "synthetic"
	// (superclass / classloader / static field of a class object).
	EdgeField []int32

	Roots   []Root
	Classes []*Class

	idmap        *idMap
	classByObjID map[uint64]*Class
	stats        ParseStats

	// Aggregates filled in by Analyze.
	ClassAgg []ClassAgg
	analyzed bool

	// Internal caches for the analysis phase.
	analysis *Analysis
}

// Stats returns the parse statistics.
func (s *Snapshot) Stats() ParseStats { return s.stats }

// ClassByObjID looks up a class by its HPROF identifier.
func (s *Snapshot) ClassByObjID(id uint64) *Class { return s.classByObjID[id] }

// NodeOf returns the node index for a raw identifier, or -1.
func (s *Snapshot) NodeOf(id uint64) int32 { return s.idmap.get(id) }

// OutStart and OutLen expose the outgoing edge window of a node.
func (s *Snapshot) OutStart(i int32) int32 { return s.EdgeStart[i] }
func (s *Snapshot) OutLen(i int32) int32   { return s.EdgeLen[i] }

// ClassOf returns the Class of a node, or nil.
func (s *Snapshot) ClassOf(i int32) *Class {
	if i < 0 || int(i) >= len(s.ClassIdx) {
		return nil
	}
	ci := s.ClassIdx[i]
	if ci < 0 || int(ci) >= len(s.Classes) {
		return nil
	}
	return s.Classes[ci]
}

// NodeName renders a readable type name for a node.
func (s *Snapshot) NodeName(i int32) string {
	if i < 0 || int(i) >= s.N {
		return "<none>"
	}
	switch s.Kind[i] {
	case KindSuperRoot:
		return "<GC roots>"
	case KindUnknown:
		return "<undefined>"
	case KindPrimArray:
		return FieldTypeName(s.ArrType[i]) + "[]"
	case KindClass:
		if c := s.ClassOf(i); c != nil {
			return "class " + c.Name
		}
		return "class <unknown>"
	case KindObjArray:
		if c := s.ClassOf(i); c != nil && c.IsArray() {
			return c.Name
		}
		return "java.lang.Object[]"
	default:
		if c := s.ClassOf(i); c != nil {
			return c.Name
		}
		return "<unknown>"
	}
}

// TypeName returns the type name used for aggregation grouping. A class object
// is deliberately reported under "class X" rather than "X": it is a different
// thing from an instance of X (it is usually a GC root, and its static
// references are what keep application state alive), and merging the two makes
// histograms and leak chains confusing.
func (s *Snapshot) TypeName(i int32) string {
	switch s.Kind[i] {
	case KindPrimArray:
		return FieldTypeName(s.ArrType[i]) + "[]"
	case KindClass:
		if c := s.ClassOf(i); c != nil {
			return "class " + c.Name
		}
		return "class <unknown>"
	default:
		if c := s.ClassOf(i); c != nil {
			return c.Name
		}
		if s.Kind[i] == KindObjArray {
			return "java.lang.Object[]"
		}
		if s.Kind[i] == KindUnknown {
			return "<undefined>"
		}
		return "<unknown>"
	}
}

// EdgeFieldName describes the field that produced edge k of node i, for
// readable reference chains.
func (s *Snapshot) EdgeFieldName(i int32, k int32) string {
	if len(s.EdgeField) == 0 {
		return "?"
	}
	ord := s.EdgeField[k]
	if ord == 0 {
		if s.Kind[i] == KindClass {
			return "<superclass/loader>"
		}
		return "[]"
	}
	ord--
	c := s.ClassOf(i)
	if c == nil {
		return "?"
	}
	var table []FieldInfo
	switch {
	case s.Kind[i] == KindClass:
		table = c.Static
	case s.Kind[i] == KindInstance:
		table = c.AllInstance
	default:
		return "[]"
	}
	if int(ord) < len(table) {
		return table[ord].Name
	}
	return "?"
}

// ClassAgg is a per-type aggregate over the heap.
type ClassAgg struct {
	Name string
	// Count is the number of live objects of this type.
	Count int64
	// Shallow is the sum of shallow sizes.
	Shallow uint64
	// Retained is the sum of retained sizes, excluding objects that are
	// dominated by another object of the same type. Naively summing per-object
	// retained sizes double counts an entire subtree for every node in it; this
	// correction is what makes "retained size of a class" meaningful, and it is
	// the same idea Eclipse MAT uses.
	Retained uint64
	// RetainedObjs counts the objects that contributed to Retained.
	RetainedObjs int64
	// Unreachable counts objects of this type not reachable from any GC root.
	Unreachable int64
	// UnreachableShallow is the shallow size of those objects. They are already
	// garbage; a writer that dumps the whole heap still reports them.
	UnreachableShallow uint64
	// Biggest is the node index of the largest single instance by retained size.
	Biggest      int32
	BiggestRet   uint64
}

// ClassAggs returns per-type aggregates sorted by retained size descending.
func (s *Snapshot) ClassAggs() []ClassAgg {
	if !s.analyzed {
		Analyze(s)
	}
	return s.ClassAgg
}

// TopClassAggs returns at most n aggregates, biggest retained first.
func (s *Snapshot) TopClassAggs(n int) []ClassAgg {
	aggs := s.ClassAggs()
	if n > 0 && len(aggs) > n {
		return aggs[:n]
	}
	return aggs
}

// StringSet is a tiny helper used by reports.
type StringSet map[string]bool

// Add inserts s and reports whether it was new.
func (ss StringSet) Add(s string) bool {
	if ss[s] {
		return false
	}
	ss[s] = true
	return true
}

// SortedKeys returns the keys in ascending order.
func (ss StringSet) SortedKeys() []string {
	out := make([]string, 0, len(ss))
	for k := range ss {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SortRootsByTag groups roots by tag for reporting.
func (s *Snapshot) RootCountsByTag() []struct {
	Tag   byte
	Name  string
	Count int64
} {
	counts := map[byte]int64{}
	for _, r := range s.Roots {
		counts[r.Tag]++
	}
	out := make([]struct {
		Tag   byte
		Name  string
		Count int64
	}, 0, len(counts))
	for tag, c := range counts {
		out = append(out, struct {
			Tag   byte
			Name  string
			Count int64
		}{tag, RootTagName(tag), c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Tag < out[j].Tag
	})
	return out
}
