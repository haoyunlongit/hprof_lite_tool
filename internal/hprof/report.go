package hprof

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// FormatBytes renders a byte count the way a human reads a heap report.
func FormatBytes(v uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case v >= gb:
		return fmt.Sprintf("%.2f GB", float64(v)/float64(gb))
	case v >= mb:
		return fmt.Sprintf("%.1f MB", float64(v)/float64(mb))
	case v >= kb:
		return fmt.Sprintf("%.1f KB", float64(v)/float64(kb))
	default:
		return fmt.Sprintf("%d B", v)
	}
}

func pct(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

func thousands(v int64) string {
	s := fmt.Sprintf("%d", v)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	pre := len(s) % 3
	if pre > 0 {
		out = append(out, s[:pre]...)
	}
	for i := pre; i < len(s); i += 3 {
		if len(out) > 0 {
			out = append(out, ',')
		}
		out = append(out, s[i:i+3]...)
	}
	return string(out)
}

// WriteStats prints a structural verification report. This deliberately mirrors
// what a format spec would say about the file, so that a surprising dump is
// obvious at a glance.
func (s *Snapshot) WriteStats(w io.Writer) {
	st := s.stats
	a := Analyze(s)
	fmt.Fprintf(w, "== dump ================================================================\n")
	fmt.Fprintf(w, "  file            %s\n", s.Path)
	fmt.Fprintf(w, "  size            %s", FormatBytes(uint64(st.FileSize)))
	if st.Gzipped {
		fmt.Fprintf(w, " (compressed on disk)")
	}
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  version         %s\n", st.Version)
	fmt.Fprintf(w, "  byte order      %s\n", dialectOrder(s))
	fmt.Fprintf(w, "  record dialect  %s\n", dialectLabel(s))
	fmt.Fprintf(w, "  id size         %d bytes\n", st.IDSize)
	fmt.Fprintf(w, "  timestamp       %d\n", st.Timestamp)
	if len(st.Heaps) > 0 {
		fmt.Fprintf(w, "  android heaps   %s\n", strings.Join(st.Heaps, ", "))
	}
	if st.Truncated {
		fmt.Fprintf(w, "  !! the dump is TRUNCATED; statistics below cover the readable prefix only\n")
	}

	fmt.Fprintf(w, "\n== records =============================================================\n")
	tags := make([]int, 0, len(st.Records))
	for t := range st.Records {
		tags = append(tags, int(t))
	}
	sort.Ints(tags)
	for _, t := range tags {
		fmt.Fprintf(w, "  %-22s 0x%02X  %s\n", RecordTagName(byte(t)), t, thousands(st.Records[byte(t)]))
	}

	fmt.Fprintf(w, "\n== heap sub-records ====================================================\n")
	subs := make([]int, 0, len(st.HeapSubs))
	for t := range st.HeapSubs {
		subs = append(subs, int(t))
	}
	sort.Ints(subs)
	for _, t := range subs {
		name := HeapSubTagName(byte(t))
		if name == "" {
			name = RootTagName(byte(t))
		}
		fmt.Fprintf(w, "  %-22s 0x%02X  %s\n", name, t, thousands(st.HeapSubs[byte(t)]))
	}

	fmt.Fprintf(w, "\n== object graph ========================================================\n")
	byKind := map[ObjectKind]int64{}
	for i := 0; i < s.N; i++ {
		byKind[s.Kind[i]]++
	}
	fmt.Fprintf(w, "  nodes                 %s\n", thousands(int64(s.N)))
	fmt.Fprintf(w, "  reference edges       %s\n", thousands(int64(len(s.EdgeTo))))
	fmt.Fprintf(w, "  classes               %s\n", thousands(int64(len(s.Classes))))
	fmt.Fprintf(w, "  strings               %s\n", thousands(int64(st.Strings)))
	fmt.Fprintf(w, "  GC roots              %s\n", thousands(int64(len(s.Roots))))
	fmt.Fprintf(w, "    reachable objects   %s\n", thousands(a.ReachableObjects))
	fmt.Fprintf(w, "    unreachable objects %s  (%s)\n", thousands(a.UnreachableObjects), FormatBytes(a.UnreachableShallow))
	fmt.Fprintf(w, "  shallow size total    %s\n", FormatBytes(a.TotalShallow))
	for _, k := range []ObjectKind{KindInstance, KindObjArray, KindPrimArray, KindClass, KindUnknown} {
		if byKind[k] > 0 {
			fmt.Fprintf(w, "  %-20s  %s\n", KindName(k), thousands(byKind[k]))
		}
	}

	fmt.Fprintf(w, "\n== GC roots by kind ====================================================\n")
	for _, rc := range s.RootCountsByTag() {
		fmt.Fprintf(w, "  %-22s 0x%02X  %s\n", rc.Name, rc.Tag, thousands(rc.Count))
	}

	fmt.Fprintf(w, "\n== dominator tree ======================================================\n")
	fmt.Fprintf(w, "  algorithm             Lengauer-Tarjan (exact)\n")
	fmt.Fprintf(w, "  reachable from root   %s of %s objects\n", thousands(a.ReachableObjects), thousands(a.ObjectCount))
	fmt.Fprintf(w, "  GC roots              %s entries\n", thousands(int64(len(s.Roots))))

	if len(st.Warnings) > 0 {
		fmt.Fprintf(w, "\n== diagnostics =========================================================\n")
		fmt.Fprintf(w, "  segment recoveries    %d\n", st.ResyncWarnings)
		fmt.Fprintf(w, "  instance size mismatches %d\n", st.FieldSizeMismatch)
		fmt.Fprintf(w, "  class size mismatches %d\n", st.InstSizeMismatch)
		fmt.Fprintf(w, "  undefined nodes       %s\n", thousands(int64(st.UndefinedNodes)))
		for _, warn := range st.Warnings {
			fmt.Fprintf(w, "  - %s\n", warn)
		}
	}
}

func dialectOrder(s *Snapshot) string {
	return s.Detected.ByteOrder
}

func dialectLabel(s *Snapshot) string {
	if s.Detected.Dialect == string(dialectName(dialectDalvikShort)) {
		return "android 1.0.3 short (tag + u2 length, no trace serials)"
	}
	return "standard (tag + u4 time + u4 length)"
}

// HistogramRow is one line of a class histogram.
type HistogramRow struct {
	Name        string
	Count       int64
	Shallow     uint64
	Retained    uint64
	Unreachable int64
	Share       float64
}

// WriteHistogram prints the per-type histogram, ordered by retained size.
func (s *Snapshot) WriteHistogram(w io.Writer, top int, byShallow bool) {
	a := Analyze(s)
	aggs := s.ClassAggs()
	if byShallow {
		sort.Slice(aggs, func(i, j int) bool { return aggs[i].Shallow > aggs[j].Shallow })
	}
	if top > 0 && len(aggs) > top {
		aggs = aggs[:top]
	}
	fmt.Fprintf(w, "%-14s %-12s %-12s %8s %-10s %s\n", "RETAINED", "SHALLOW", "COUNT", "%HEAP", "GARBAGE", "TYPE")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))
	var totR, totS uint64
	for _, g := range aggs {
		totR += g.Retained
		totS += g.Shallow
		unreach := "-"
		if g.Unreachable > 0 {
			unreach = FormatBytes(g.UnreachableShallow)
		}
		fmt.Fprintf(w, "%-14s %-12s %-12s %7.1f%% %-10s %s\n",
			FormatBytes(g.Retained), FormatBytes(g.Shallow), thousands(g.Count),
			pct(g.Retained, a.ReachableShallow), unreach, g.Name)
	}
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))
	fmt.Fprintf(w, "%-14s %-12s  top %d of %d types; live heap = %s\n",
		FormatBytes(totR), FormatBytes(totS), len(aggs), len(s.ClassAggs()), FormatBytes(a.ReachableShallow))
}

// Suspect is one candidate leak, with the evidence that produced it.
type Suspect struct {
	Type        string   `json:"type"`
	Retained    uint64   `json:"retained"`
	Shallow     uint64   `json:"shallow"`
	Count       int64    `json:"count"`
	ShareOfHeap float64  `json:"share_of_heap_pct"`
	Biggest     uint64   `json:"biggest_instance_retained"`
	BiggestID   uint64   `json:"biggest_instance_id"`
	RootTag     string   `json:"gc_root"`
	RootPath    string   `json:"root_path"`
	Reasons     []string `json:"reasons"`
	Score       float64  `json:"score"`
}

// containerHints are type-name fragments that mean "this object exists to hold
// other objects", which makes it a far more likely leak root than a leaf value.
var containerHints = []string{
	"HashMap", "ArrayList", "LinkedList", "ArrayDeque", "HashSet", "TreeMap",
	"ConcurrentHashMap", "SparseArray", "LruCache", "ArrayMap", "Vector",
	"WeakHashMap", "Hashtable", "ArrayBlockingQueue", "LinkedBlockingQueue",
	"CopyOnWriteArrayList", "Bundle", "JSONObject", "JSONArray", "[",
}

func looksLikeContainer(name string) bool {
	for _, h := range containerHints {
		if strings.Contains(name, h) {
			return true
		}
	}
	return false
}

var shortestRootPathForSuspect = func(a *Analysis, target int32, includeWeak bool, maxDepth int) RootPath {
	return a.ShortestRootPath(target, includeWeak, maxDepth)
}

func suspectPathCandidateLimit(top, total int) int {
	if total <= 0 {
		return 0
	}
	if top <= 0 || top >= total {
		return total
	}
	limit := top * 4
	if limit < 64 {
		limit = 64
	}
	if limit > total {
		limit = total
	}
	return limit
}

func compareSuspects(out []Suspect, i, j int) bool {
	if out[i].Score != out[j].Score {
		return out[i].Score > out[j].Score
	}
	if out[i].Retained != out[j].Retained {
		return out[i].Retained > out[j].Retained
	}
	return out[i].Type < out[j].Type
}

func fillSuspectRootPath(s *Snapshot, a *Analysis, sp *Suspect, node int32) {
	if node < 0 || sp.RootPath != "" {
		return
	}
	p := shortestRootPathForSuspect(a, node, false, 64)
	sp.RootTag = RootTagName(p.RootTag)
	sp.RootPath = PathString(p)
	if !p.Found {
		sp.RootTag = "<unreachable>"
	}
	// A static field holder means a class object is on the chain, which is
	// the classic "singleton keeps everything alive" signature.
	if len(p.Steps) >= 2 && s.Kind[p.Steps[0].Node] == KindClass {
		sp.Reasons = append(sp.Reasons, "held by a static field on "+p.Steps[0].TypeName)
		sp.Score += 12
	}
	if p.Weak {
		sp.Reasons = append(sp.Reasons, "chain relies on a weak/soft reference (probably not a leak)")
		sp.Score -= 15
	}
}

// Suspects ranks types that look like leaks, combining retained size, how much
// of the heap they own, whether their reference chain goes through a static
// field and whether they are containers.
//
// The scoring is intentionally transparent and rule-based rather than a learned
// black box: a leak report is only useful if a human can check each claim.
func (s *Snapshot) Suspects(top int) []Suspect {
	a := Analyze(s)
	aggs := s.ClassAggs()
	var out []Suspect
	biggestByID := map[uint64]int32{}
	for _, g := range aggs {
		if g.Retained == 0 {
			continue
		}
		share := pct(g.Retained, a.ReachableShallow)
		sp := Suspect{
			Type:        g.Name,
			Retained:    g.Retained,
			Shallow:     g.Shallow,
			Count:       g.Count,
			ShareOfHeap: share,
			Biggest:     g.BiggestRet,
		}
		if g.Biggest >= 0 {
			sp.BiggestID = s.IDs[g.Biggest]
			biggestByID[sp.BiggestID] = g.Biggest
		}
		if looksLikeContainer(g.Name) {
			sp.Reasons = append(sp.Reasons, "container type")
		}
		if g.Unreachable > 0 {
			sp.Reasons = append(sp.Reasons, fmt.Sprintf("%s unreachable instances (already garbage, dumped because the writer included them)", thousands(g.Unreachable)))
		}
		if share >= 5 {
			sp.Reasons = append(sp.Reasons, fmt.Sprintf("owns %.1f%% of the live heap", share))
		}
		if g.Count > 1000 {
			avg := g.Retained / uint64(g.Count)
			if avg > 64*1024 {
				sp.Reasons = append(sp.Reasons, fmt.Sprintf("avg retained per instance %s", FormatBytes(avg)))
			}
		}
		// Transparent score: retained share dominates, with bonuses for the
		// signals that usually distinguish a leak from ordinary data.
		score := share
		if looksLikeContainer(g.Name) {
			score += 8
		}
		sp.Score = score
		out = append(out, sp)
	}
	sort.SliceStable(out, func(i, j int) bool { return compareSuspects(out, i, j) })
	limit := suspectPathCandidateLimit(top, len(out))
	for i := 0; i < limit; i++ {
		node, ok := biggestByID[out[i].BiggestID]
		if ok {
			fillSuspectRootPath(s, a, &out[i], node)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return compareSuspects(out, i, j) })
	finalLimit := len(out)
	if top > 0 && finalLimit > top {
		finalLimit = top
	}
	for i := 0; i < finalLimit; i++ {
		node, ok := biggestByID[out[i].BiggestID]
		if ok {
			fillSuspectRootPath(s, a, &out[i], node)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return compareSuspects(out, i, j) })
	if top > 0 && len(out) > top {
		out = out[:top]
	}
	return out
}

// WriteSuspects prints the leak-suspect report.
func (s *Snapshot) WriteSuspects(w io.Writer, top int) {
	a := Analyze(s)
	rows := s.Suspects(top)
	if len(rows) == 0 {
		fmt.Fprintf(w, "no suspects: the heap is empty or no type retains anything\n")
		return
	}
	fmt.Fprintf(w, "live heap: %s in %s objects; %s unreachable (%s) not held by any root\n\n",
		FormatBytes(a.ReachableShallow), thousands(a.ReachableObjects),
		thousands(a.UnreachableObjects), FormatBytes(a.UnreachableShallow))
	for i, r := range rows {
		fmt.Fprintf(w, "#%d  %s\n", i+1, r.Type)
		fmt.Fprintf(w, "    retained %s (%.1f%% of live heap)   instances %s   score %.1f\n",
			FormatBytes(r.Retained), r.ShareOfHeap, thousands(r.Count), r.Score)
		if r.Biggest > 0 {
			fmt.Fprintf(w, "    biggest instance 0x%x retains %s\n", r.BiggestID, FormatBytes(r.Biggest))
			fmt.Fprintf(w, "    reference chain: %s\n", r.RootPath)
		}
		for _, reason := range r.Reasons {
			fmt.Fprintf(w, "    - %s\n", reason)
		}
		fmt.Fprintln(w)
	}
}

// WriteClassInfo prints the decoded field table of the classes whose name
// contains needle. This is the fastest way to sanity-check that a dump's field
// descriptors were decoded correctly, because the flattened field list is what
// both the shallow size and every reference edge are derived from.
func (s *Snapshot) WriteClassInfo(w io.Writer, needle string, top int) int {
	shown := 0
	for _, c := range s.Classes {
		if needle != "" && !strings.Contains(c.Name, needle) {
			continue
		}
		if top > 0 && shown >= top {
			break
		}
		shown++
		fmt.Fprintf(w, "%s\n", c.Name)
		fmt.Fprintf(w, "  class object id    0x%x\n", c.ObjID)
		fmt.Fprintf(w, "  node index         %d\n", c.Idx)
		if sup := s.ClassOf(c.SuperIdx); sup != nil {
			fmt.Fprintf(w, "  superclass         %s\n", sup.Name)
		}
		if ld := s.ClassOf(c.LoaderIdx); ld != nil {
			fmt.Fprintf(w, "  classloader        %s\n", ld.Name)
		}
		sum := uint32(0)
		for _, f := range c.AllInstance {
			sum += f.Size
		}
		fmt.Fprintf(w, "  instanceSize       %d (sum of flattened field widths %d)\n", c.InstSize, sum)
		if c.InstSize > sum {
			fmt.Fprintf(w, "                     %d bytes are object-header overhead ART includes but does not describe as fields\n", c.InstSize-sum)
		}
		fmt.Fprintf(w, "  declared fields    %d, static fields %d, flattened instance fields %d\n",
			len(c.Declared), len(c.Static), len(c.AllInstance))
		for _, f := range c.Declared {
			fmt.Fprintf(w, "    instance %-32s %-8s %d bytes\n", f.Name, FieldTypeName(f.Type), f.Size)
		}
		for _, f := range c.Static {
			fmt.Fprintf(w, "    static   %-32s %-8s %d bytes%s\n", f.Name, FieldTypeName(f.Type), f.Size,
				map[bool]string{true: "  (reference: keeps its target alive)"}[f.Type == TypeObject])
		}
		for _, g := range s.ClassAggs() {
			if g.Name == c.Name {
				fmt.Fprintf(w, "  instances          %s, shallow %s, retained %s\n",
					thousands(g.Count), FormatBytes(g.Shallow), FormatBytes(g.Retained))
				break
			}
		}
		fmt.Fprintln(w)
	}
	if shown == 0 {
		fmt.Fprintf(w, "no class matching %q in this dump\n", needle)
	}
	return shown
}

// JSONReport is the machine-readable form of a single-dump report, meant to be
// consumed by a CI job or an analysis service.
type JSONReport struct {
	File        string     `json:"file"`
	Version     string     `json:"version"`
	ByteOrder   string     `json:"byte_order"`
	Dialect     string     `json:"dialect"`
	IDSize      int        `json:"id_size"`
	Truncated   bool       `json:"truncated"`
	Nodes       int        `json:"nodes"`
	Edges       int        `json:"edges"`
	Roots       int        `json:"roots"`
	HeapBytes   uint64     `json:"live_heap_bytes"`
	Unreachable uint64     `json:"unreachable_bytes"`
	Suspects    []Suspect  `json:"suspects"`
	TopTypes    []ClassAgg `json:"top_types"`
	Warnings    []string   `json:"warnings,omitempty"`
}

// Report builds the machine-readable report.
func (s *Snapshot) Report(top int) JSONReport {
	a := Analyze(s)
	r := JSONReport{
		File:        s.Path,
		Version:     s.stats.Version,
		ByteOrder:   dialectOrder(s),
		Dialect:     dialectLabel(s),
		IDSize:      s.stats.IDSize,
		Truncated:   s.stats.Truncated,
		Nodes:       s.N,
		Edges:       len(s.EdgeTo),
		Roots:       len(s.Roots),
		HeapBytes:   a.ReachableShallow,
		Unreachable: a.UnreachableShallow,
		Suspects:    s.Suspects(top),
		Warnings:    s.stats.Warnings,
	}
	aggs := s.ClassAggs()
	if top > 0 && len(aggs) > top {
		aggs = aggs[:top]
	}
	r.TopTypes = aggs
	return r
}
