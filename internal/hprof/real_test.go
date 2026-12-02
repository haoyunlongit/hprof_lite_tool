package hprof

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// testDump returns the path of a real dump in testdata, or "" when the (large,
// machine-specific) sample is absent. Tests skip in that case so that the suite
// stays runnable anywhere.
func testDump(t *testing.T, names ...string) string {
	t.Helper()
	for _, n := range names {
		p := filepath.Join("..", "..", "testdata", n)
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			return p
		}
	}
	return ""
}

// TestArtShadowFieldIsRealClassPointer is the load-bearing structural question
// for Android dumps: ART emits a synthetic instance field named
// "shadow$_klass_" on java.lang.Object, and whether its value is the real class
// pointer determines whether every reference in every instance body is read at
// the right offset.
//
// The test is simply: for a sample of instances, the shadow field's target must
// be the instance's own class object. If the field order were wrong, the values
// would be shifted and the targets would scatter across unrelated types.
func TestArtShadowFieldIsRealClassPointer(t *testing.T) {
	path := testDump(t, "sample103.hprof.gz", "sample_std.hprof")
	if path == "" {
		t.Skip("no sample dump in testdata")
	}
	opts := DefaultOptions()
	opts.Tolerant = true
	s, err := ParseFile(path, opts)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Find the flattened index of shadow$_klass_ in an arbitrary class.
	var shadowOrd int32 = -1
	for _, c := range s.Classes {
		for i, f := range c.AllInstance {
			if f.Name == "shadow$_klass_" {
				shadowOrd = int32(i)
				break
			}
		}
		if shadowOrd >= 0 {
			break
		}
	}
	if shadowOrd < 0 {
		t.Skip("dump has no shadow$_klass_ field (not an ART dump?)")
	}
	// Walk the raw edges without the synthetic-field filter by re-parsing with
	// RawFields so that the shadow edge is present.
	opts.RawFields = true
	raw, err := ParseFile(path, opts)
	if err != nil {
		t.Fatalf("parse raw: %v", err)
	}
	checked, matched := 0, 0
	for i := int32(0); i < int32(raw.N) && checked < 20000; i++ {
		if raw.Kind[i] != KindInstance {
			continue
		}
		c := raw.ClassOf(i)
		if c == nil || int(shadowOrd) >= len(c.AllInstance) {
			continue
		}
		if c.AllInstance[shadowOrd].Name != "shadow$_klass_" {
			continue
		}
		// The shadow field is the first instance field.
		start := raw.EdgeStart[i]
		if raw.EdgeLen[i] == 0 || raw.EdgeField[start] != shadowOrd+1 {
			continue
		}
		checked++
		target := raw.EdgeTo[start]
		if target == c.Idx {
			matched++
		}
	}
	if checked == 0 {
		t.Fatalf("no instance carried a shadow$_klass_ edge; the flattened field order is probably wrong")
	}
	ratio := float64(matched) / float64(checked)
	t.Logf("shadow$_klass_ edges pointing at the object's own class: %d/%d (%.1f%%)", matched, checked, ratio*100)
	if ratio < 0.99 {
		t.Errorf("shadow$_klass_ is not the class pointer (%.1f%% match): instance field order or offsets are wrong", ratio*100)
	}
}

// TestRealDumpSanity parses a real dump and asserts the invariants that the
// whole analysis rests on: exact field tiling, a mostly-defined reference
// graph, and a dominator tree whose root retains the entire live heap.
func TestRealDumpSanity(t *testing.T) {
	path := testDump(t, "sample103.hprof.gz", "sample_std.hprof")
	if path == "" {
		t.Skip("no sample dump in testdata")
	}
	s, err := ParseFile(path, DefaultOptions())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	st := s.Stats()
	if st.FieldSizeMismatch != 0 {
		t.Errorf("field descriptors did not tile %d instance bodies exactly", st.FieldSizeMismatch)
	}
	if st.ResyncWarnings != 0 {
		t.Errorf("unexpected segment recoveries: %d", st.ResyncWarnings)
	}
	undef := 0
	for i := 0; i < s.N; i++ {
		if s.Kind[i] == KindUnknown {
			undef++
		}
	}
	if undef*4 > s.N {
		t.Errorf("%d of %d nodes are undefined: reference edges are probably misaligned", undef, s.N)
	}
	a := Analyze(s)
	if !a.DomConverged {
		t.Error("dominator tree did not converge")
	}
	root := a.IDom[a.S.RootSuper()]
	if root != s.SuperIdx {
		t.Errorf("super-root's dominator is %d, want itself (%d)", root, s.SuperIdx)
	}
	// The super-root must retain the whole live heap.
	if a.Retained[s.SuperIdx] != a.ReachableShallow {
		t.Errorf("super-root retains %d bytes but the live heap is %d", a.Retained[s.SuperIdx], a.ReachableShallow)
	}
	// For every reachable node, the dominator must have a smaller RPO number,
	// which is what makes the retained accumulation correct.
	rpoNum := make([]int32, s.N)
	for i := range rpoNum {
		rpoNum[i] = -1
	}
	for i, v := range a.RPO {
		rpoNum[v] = int32(i)
	}
	for _, v := range a.RPO {
		d := a.IDom[v]
		if d < 0 || d == v {
			continue
		}
		if rpoNum[d] >= rpoNum[v] {
			t.Fatalf("dominator %d does not precede %d in RPO order", d, v)
		}
	}
	t.Logf("%s: %s live, %s objects, %s edges, dom in %d iterations",
		filepath.Base(path), FormatBytes(a.ReachableShallow), thousands(a.ReachableObjects),
		thousands(int64(len(s.EdgeTo))), a.DomIterations)
}

// RootSuper is a test helper exposing the super-root index.
func (s *Snapshot) RootSuper() int32 { return s.SuperIdx }

// TestRetainedSanity checks the fundamental property of retained size: an
// object's retained size is at least its shallow size, and a container's
// retained size covers the objects it dominates.
func TestRetainedSanity(t *testing.T) {
	path := testDump(t, "sample103.hprof.gz", "sample_std.hprof")
	if path == "" {
		t.Skip("no sample dump in testdata")
	}
	s, err := ParseFile(path, DefaultOptions())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	a := Analyze(s)
	bad := 0
	for i := 0; i < s.N; i++ {
		if uint64(s.Shallow[i]) > a.Retained[i] {
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d nodes have retained < shallow", bad)
	}
	// Aggregate retained per type must never exceed the live heap.
	for _, g := range s.ClassAggs() {
		if g.Retained > a.ReachableShallow {
			t.Errorf("type %s claims retained %s > live heap %s", g.Name, FormatBytes(g.Retained), FormatBytes(a.ReachableShallow))
			break
		}
	}
	fmt.Fprintln(os.Stderr)
}

func TestSuspectsOnlyComputeRootPathsForCandidateWindow(t *testing.T) {
	path := testDump(t, "sample103.hprof.gz", "sample_std.hprof")
	if path == "" {
		t.Skip("no sample dump in testdata")
	}
	s, err := ParseFile(path, DefaultOptions())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	old := shortestRootPathForSuspect
	calls := 0
	shortestRootPathForSuspect = func(a *Analysis, target int32, includeWeak bool, maxDepth int) RootPath {
		calls++
		return old(a, target, includeWeak, maxDepth)
	}
	defer func() { shortestRootPathForSuspect = old }()

	rows := s.Suspects(5)
	if len(rows) == 0 {
		t.Fatal("expected suspects")
	}
	limit := suspectPathCandidateLimit(5, len(s.ClassAggs()))
	if calls == 0 {
		t.Fatal("expected at least one root path lookup")
	}
	if calls > limit {
		t.Fatalf("root path lookups = %d, want <= candidate window %d", calls, limit)
	}
}
