package hprof

import (
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// Analysis is the derived layer on top of a parsed Snapshot: reachability, the
// dominator tree, retained sizes, GC-root attribution and per-type aggregates.
//
// Everything a memory-leak report needs is computed from these primitives, and
// nothing here depends on the file format any more.
type Analysis struct {
	S *Snapshot

	// Reverse adjacency (predecessors), as per-node (start, len) windows into
	// RevTo. RevTo holds source node indices.
	RevStart []int32
	RevLen   []int32
	RevTo    []int32

	// Reachable marks nodes reachable from the synthetic super-root.
	Reachable []bool
	// RootTag is the strongest GC root tag that directly references a node,
	// or 0 when the node is not itself a root.
	RootTag []byte

	// IDom is the immediate dominator of each node, -1 when unreachable.
	IDom []int32
	// RPO is the reverse post-order of the reachable graph; idom[v] always has
	// a smaller RPO number than v, which is what makes the retained-size
	// accumulation a single backwards sweep.
	RPO []int32

	// Retained is the retained size of each node: the sum of shallow sizes of
	// every object this node dominates. It is the single most useful number in
	// heap analysis, because shallow size of a container tells you nothing.
	Retained []uint64

	DomConverged  bool
	DomIterations int

	// DFS bookkeeping shared by the dominator pass and the retained-size
	// accumulation: dfn maps a node to its 1-based DFS number (0 = unreachable),
	// vnum is the inverse, parentDFN is the DFS parent in DFS-number space.
	dfn       []int32
	vnum      []int32
	parentDFN []int32

	TotalShallow       uint64
	ReachableShallow   uint64
	ObjectCount        int64
	ReachableObjects   int64
	UnreachableObjects int64
	UnreachableShallow uint64

	// TypeNames and TypeOf give a dense type name index per node, used for
	// aggregation without repeated string comparisons.
	TypeNames []string
	TypeOf    []int32
}

// Analyze computes the derived layer. It is idempotent: repeated calls return
// the cached analysis.
func Analyze(s *Snapshot) *Analysis {
	if s.analysis != nil {
		return s.analysis
	}
	t0 := time.Now()
	a := &Analysis{S: s}
	step := func(name string, from time.Time) time.Time {
		if os.Getenv("HPROF_TRACE") != "" {
			fmt.Fprintf(os.Stderr, "[hprof] analysis step %s took %v\n", name, time.Since(from).Round(time.Millisecond))
		}
		return time.Now()
	}
	a.buildReverse()
	t1 := step("reverse-graph", t0)
	a.buildTypeIndex()
	t2 := step("type-index", t1)
	a.traverse()
	t3 := step("traverse", t2)
	a.computeDominators()
	t4 := step("dominators", t3)
	a.computeRetained()
	t5 := step("retained", t4)
	a.aggregate()
	t6 := step("aggregate", t5)
	_ = t5
	_ = t6
	if os.Getenv("HPROF_TRACE") != "" {
		fmt.Fprintf(os.Stderr, "[hprof] analysis: dom iterations=%d converged=%v\n", a.DomIterations, a.DomConverged)
	}
	s.analysis = a
	s.analyzed = true
	return a
}

func (s *Snapshot) analysisOrCompute() *Analysis { return Analyze(s) }

// buildReverse builds the predecessor lists with a counting sort, so the
// dominator computation and root-path search can walk backwards without a
// per-node slice allocation.
func (a *Analysis) buildReverse() {
	s := a.S
	n := s.N
	cnt := make([]int32, n+1)
	for k := 0; k < len(s.EdgeTo); k++ {
		t := s.EdgeTo[k]
		if t >= 0 && int(t) < n {
			cnt[t]++
		}
	}
	start := make([]int32, n+1)
	total := int32(0)
	for i := 0; i < n; i++ {
		start[i] = total
		total += cnt[i]
	}
	start[n] = total
	rev := make([]int32, total)
	fill := make([]int32, n+1)
	copy(fill, start)
	for u := int32(0); u < int32(n); u++ {
		es := s.EdgeStart[u]
		el := s.EdgeLen[u]
		for k := int32(0); k < el; k++ {
			t := s.EdgeTo[es+k]
			if t < 0 || int(t) >= n {
				continue
			}
			rev[fill[t]] = u
			fill[t]++
		}
	}
	a.RevStart = start[:n]
	a.RevLen = make([]int32, n)
	for i := 0; i < n; i++ {
		a.RevLen[i] = start[i+1] - start[i]
	}
	a.RevTo = rev
}

// buildTypeIndex assigns a dense type name index to every node.
func (a *Analysis) buildTypeIndex() {
	s := a.S
	idx := make(map[string]int32, 4096)
	names := make([]string, 0, 4096)
	a.TypeOf = make([]int32, s.N)
	for i := 0; i < s.N; i++ {
		name := s.TypeName(int32(i))
		id, ok := idx[name]
		if !ok {
			id = int32(len(names))
			idx[name] = id
			names = append(names, name)
		}
		a.TypeOf[i] = id
	}
	a.TypeNames = names
}

// traverse performs the single DFS that everything else depends on: it marks
// reachability, yields the reverse post-order used by the retained-size
// accumulation, and yields the DFS numbering and parents that Lengauer-Tarjan
// needs. Sharing one traversal matters: the "dominator appears earlier in the
// order" invariant that makes the retained sweep a single backwards pass only
// holds for orders derived from the same DFS.
func (a *Analysis) traverse() {
	s := a.S
	n := s.N
	root := s.SuperIdx
	dfn := make([]int32, n)
	vnum := make([]int32, 1, 1024) // 1-based: vnum[i] is the node with DFS number i
	parentDFN := make([]int32, 1, 1024)
	post := make([]int32, 0, 1024)
	reach := make([]bool, n)

	type frame struct {
		node int32
		ei   int32
	}
	stack := make([]frame, 0, 1024)
	reach[root] = true
	dfn[root] = 1
	vnum = append(vnum, root)
	parentDFN = append(parentDFN, 0)
	stack = append(stack, frame{root, 0})

	for len(stack) > 0 {
		f := &stack[len(stack)-1]
		start := s.EdgeStart[f.node]
		el := s.EdgeLen[f.node]
		if f.ei < el {
			t := s.EdgeTo[start+f.ei]
			f.ei++
			if t >= 0 && int(t) < n && !reach[t] {
				reach[t] = true
				dfn[t] = int32(len(vnum))
				vnum = append(vnum, t)
				parentDFN = append(parentDFN, dfn[f.node])
				stack = append(stack, frame{t, 0})
			}
			continue
		}
		post = append(post, f.node)
		stack = stack[:len(stack)-1]
	}

	rpo := make([]int32, len(post))
	for i, v := range post {
		rpo[len(post)-1-i] = v
	}

	a.Reachable = reach
	a.RPO = rpo
	a.dfn = dfn
	a.vnum = vnum
	a.parentDFN = parentDFN

	// GC root attribution: the strongest root tag that references each node.
	rootTag := make([]byte, n)
	for _, r := range s.Roots {
		if r.Node < 0 || int(r.Node) >= n {
			continue
		}
		cur := rootTag[r.Node]
		if cur == 0 || rootPriority(r.Tag) > rootPriority(cur) {
			rootTag[r.Node] = r.Tag
		}
	}
	a.RootTag = rootTag

	for i := 0; i < n; i++ {
		if s.Kind[i] == KindSuperRoot {
			continue
		}
		sh := uint64(s.Shallow[i])
		a.TotalShallow += sh
		a.ObjectCount++
		if reach[i] {
			a.ReachableShallow += sh
			a.ReachableObjects++
		} else {
			a.UnreachableShallow += sh
			a.UnreachableObjects++
		}
	}
}

// rootPriority ranks GC root tags by how much they tell you about a leak.
// Thread and JNI roots point at active code; sticky-class and VM-internal roots
// usually mean "a static field or the VM itself holds this".
func rootPriority(tag byte) int {
	switch tag {
	case SubRootJavaFrame, SubRootJNILocal, SubRootNativeStack, SubRootThreadBlock, SubRootThreadObj:
		return 6
	case SubRootJNIGlobal, SubRootJNIMonitor:
		return 5
	case SubRootStickyClass, SubRootVMInternal:
		return 4
	case SubRootMonitorUsed:
		return 3
	case SubRootInternedString, SubRootFinalizing, SubRootDebugger, SubRootReferenceCleanup:
		return 2
	default:
		return 1
	}
}

// computeDominators builds the dominator tree with Lengauer-Tarjan (with path
// compression), operating entirely in DFS-number space.
//
// An iterative flow-graph algorithm was tried first and rejected on measured
// behaviour: on a real 933k-object Android heap it burned its whole step budget
// inside a single fixpoint pass and never converged, because an object graph is
// not a control-flow graph and is full of back edges. Lengauer-Tarjan is exact,
// near-linear and has no convergence behaviour to tune.
func (a *Analysis) computeDominators() {
	s := a.S
	k := len(a.vnum) - 1 // number of reachable nodes
	idom := make([]int32, s.N)
	for i := range idom {
		idom[i] = -1
	}
	if k <= 0 {
		a.IDom = idom
		a.DomConverged = true
		return
	}
	root := s.SuperIdx
	idom[root] = root
	if k == 1 {
		a.IDom = idom
		a.DomConverged = true
		return
	}

	semi := make([]int32, k+1)
	label := make([]int32, k+1)
	ancestor := make([]int32, k+1)
	dom := make([]int32, k+1)
	for i := 0; i <= k; i++ {
		semi[i] = int32(i)
		label[i] = int32(i)
	}
	bucketHead := make([]int32, k+1)
	bucketNext := make([]int32, k+1)
	for i := range bucketHead {
		bucketHead[i] = -1
		bucketNext[i] = -1
	}
	scratch := make([]int32, 0, 64)

	for i := k; i >= 2; i-- {
		w := a.vnum[i]
		// Step 2: the semi-dominator is the minimum over predecessors.
		sw := semi[i]
		ps, pn := a.RevStart[w], a.RevLen[w]
		for t := int32(0); t < pn; t++ {
			du := a.dfn[a.RevTo[ps+t]]
			if du == 0 {
				continue
			}
			ui := a.ltEval(du, ancestor, label, semi, &scratch)
			if semi[ui] < sw {
				sw = semi[ui]
			}
		}
		semi[i] = sw
		// Step 3: defer the decision to the semi-dominator's bucket.
		b := semi[i]
		bucketNext[i] = bucketHead[b]
		bucketHead[b] = int32(i)
		// Step 4: link into the forest.
		p := a.parentDFN[i]
		ancestor[int32(i)] = p
		// Step 5: resolve everything waiting on the parent.
		for v := bucketHead[p]; v != -1; {
			nx := bucketNext[v]
			u := a.ltEval(v, ancestor, label, semi, &scratch)
			if semi[u] < semi[v] {
				dom[v] = u
			} else {
				dom[v] = p
			}
			v = nx
		}
		bucketHead[p] = -1
	}
	// Step 6: finalise.
	for i := 2; i <= k; i++ {
		if dom[i] != semi[i] {
			dom[i] = dom[dom[i]]
		}
		idom[a.vnum[i]] = a.vnum[dom[i]]
	}
	a.IDom = idom
	a.DomConverged = true
}

// ltEval is the "eval" of Lengauer-Tarjan: it returns the vertex with the
// minimum semi-dominator on the path from v to the root of its forest, applying
// path compression on the way. The traversal is done iteratively from the top
// down so that a deep forest cannot overflow the stack.
func (a *Analysis) ltEval(v int32, ancestor, label, semi []int32, scratch *[]int32) int32 {
	if ancestor[v] == 0 {
		return label[v]
	}
	st := (*scratch)[:0]
	u := v
	for ancestor[ancestor[u]] != 0 {
		st = append(st, u)
		u = ancestor[u]
	}
	for i := len(st) - 1; i >= 0; i-- {
		x := st[i]
		ax := ancestor[x]
		if semi[label[ax]] < semi[label[x]] {
			label[x] = label[ax]
		}
		ancestor[x] = ancestor[ax]
	}
	*scratch = st
	return label[v]
}

// computeRetained accumulates shallow sizes up the dominator tree. Walking the
// RPO backwards guarantees that every node is added to its dominator before
// that dominator is itself added upwards.
func (a *Analysis) computeRetained() {
	s := a.S
	ret := make([]uint64, s.N)
	for i := 0; i < s.N; i++ {
		ret[i] = uint64(s.Shallow[i])
	}
	for i := len(a.RPO) - 1; i >= 1; i-- {
		v := a.RPO[i]
		d := a.IDom[v]
		if d < 0 || d == v {
			continue
		}
		ret[d] += ret[v]
	}
	a.Retained = ret
}

// aggregate produces per-type totals. Retained sizes are summed without double
// counting: a node whose dominator has the same type is skipped, because its
// footprint is already inside that dominator's retained size. Without this
// correction a single linked structure makes its own type look N times bigger
// than the heap.
func (a *Analysis) aggregate() {
	s := a.S
	aggs := make([]ClassAgg, len(a.TypeNames))
	for i := range aggs {
		aggs[i].Name = a.TypeNames[i]
		aggs[i].Biggest = -1
	}
	for i := 0; i < s.N; i++ {
		if s.Kind[i] == KindSuperRoot {
			continue
		}
		t := a.TypeOf[i]
		g := &aggs[t]
		g.Count++
		g.Shallow += uint64(s.Shallow[i])
		if !a.Reachable[i] {
			// Unreachable objects are not part of the live heap, and they have
			// no dominator. Counting their sizes as "retained" would make a
			// type appear to own more than the whole live heap, which is how a
			// report loses its reader's trust.
			g.Unreachable++
			g.UnreachableShallow += uint64(s.Shallow[i])
			continue
		}
		d := a.IDom[i]
		sameTypeDom := d >= 0 && d != int32(i) && a.TypeOf[d] == t
		if !sameTypeDom {
			g.Retained += a.Retained[i]
			g.RetainedObjs++
		}
		if a.Retained[i] > g.BiggestRet {
			g.BiggestRet = a.Retained[i]
			g.Biggest = int32(i)
		}
	}
	// Objects that only exist in the unreachable part still deserve a "biggest"
	// pointer for reporting.
	for i := 0; i < s.N; i++ {
		if s.Kind[i] == KindSuperRoot || a.Reachable[i] {
			continue
		}
		t := a.TypeOf[i]
		g := &aggs[t]
		if g.Biggest < 0 && uint64(s.Shallow[i]) > 0 {
			g.Biggest = int32(i)
			g.BiggestRet = uint64(s.Shallow[i])
		}
	}
	sort.Slice(aggs, func(i, j int) bool {
		if aggs[i].Retained != aggs[j].Retained {
			return aggs[i].Retained > aggs[j].Retained
		}
		return aggs[i].Shallow > aggs[j].Shallow
	})
	s.ClassAgg = aggs
}

// ------------------------------------------------------------------ root paths

// PathStep is one hop of a reference chain, described the way a human reads it.
type PathStep struct {
	Node     int32
	TypeName string
	// Field is the field of this object that holds the next object in the
	// chain; empty for the final step.
	Field string
	// EdgeIndex is the forward edge index used, or -1.
	EdgeIndex int32
}

// RootPath describes how a GC root keeps an object alive.
type RootPath struct {
	Steps []PathStep
	// RootTag is the tag of the root the chain starts from.
	RootTag byte
	// Weak indicates the chain relies on a weak/soft/phantom reference and
	// therefore does not actually keep the object alive.
	Weak bool
	// Found is false when the object is unreachable from every root.
	Found bool
}

// ShortestRootPath finds the shortest strong reference chain from a GC root to
// the target, walking the reverse graph breadth-first.
//
// Weak, soft and phantom references are excluded by default: a WeakReference's
// referent is not kept alive, and following that edge is the single most common
// source of bogus leak reports in hand-rolled tools.
func (a *Analysis) ShortestRootPath(target int32, includeWeak bool, maxDepth int) RootPath {
	s := a.S
	var out RootPath
	if target < 0 || int(target) >= s.N {
		return out
	}
	if maxDepth <= 0 {
		maxDepth = 64
	}
	if a.RootTag[target] != 0 {
		out.Found = true
		out.RootTag = a.RootTag[target]
		out.Steps = []PathStep{{Node: target, TypeName: s.NodeName(target)}}
		return out
	}
	if !a.Reachable[target] {
		return out
	}
	const unset = int32(math.MinInt32)
	parent := make([]int32, s.N)
	weakUsed := make([]bool, s.N)
	for i := range parent {
		parent[i] = unset
	}
	parent[target] = -1
	depth := make([]int32, s.N)
	for i := range depth {
		depth[i] = -1
	}
	depth[target] = 0
	queue := []int32{target}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if depth[v] >= int32(maxDepth) {
			continue
		}
		start := a.RevStart[v]
		n := a.RevLen[v]
		for k := int32(0); k < n; k++ {
			u := a.RevTo[start+k]
			if parent[u] != unset {
				continue
			}
			ei := a.strongestEdgeTo(u, v)
			weak := false
			if ei < 0 {
				if !includeWeak {
					continue
				}
				ei = a.anyEdgeTo(u, v)
				if ei < 0 {
					continue
				}
				weak = true
			}
			parent[u] = v
			weakUsed[u] = weak
			depth[u] = depth[v] + 1
			if a.RootTag[u] != 0 {
				out.Found = true
				out.RootTag = a.RootTag[u]
				// Reconstruct the chain from the root down to the target.
				chain := []int32{u}
				for cur := u; cur != target; {
					cur = parent[cur]
					chain = append(chain, cur)
				}
				out.Steps = make([]PathStep, 0, len(chain))
				for i, node := range chain {
					st := PathStep{Node: node, TypeName: s.NodeName(node)}
					if i+1 < len(chain) {
						next := chain[i+1]
						ei := a.strongestEdgeTo(node, next)
						if ei < 0 {
							out.Weak = true
							ei = a.anyEdgeTo(node, next)
						}
						st.EdgeIndex = ei
						if ei >= 0 {
							st.Field = s.EdgeFieldName(node, ei)
						} else {
							st.Field = "?"
						}
					}
					out.Steps = append(out.Steps, st)
				}
				return out
			}
			queue = append(queue, u)
		}
	}
	return out
}

// anyEdgeTo returns the index of any edge u->v.
func (a *Analysis) anyEdgeTo(u, v int32) int32 {
	s := a.S
	start := s.EdgeStart[u]
	n := s.EdgeLen[u]
	for k := int32(0); k < n; k++ {
		if s.EdgeTo[start+k] == v {
			return start + k
		}
	}
	return -1
}

// strongestEdgeTo returns the index of a non-weak edge u->v, or -1 when every
// edge from u to v is a weak reference.
func (a *Analysis) strongestEdgeTo(u, v int32) int32 {
	s := a.S
	start := s.EdgeStart[u]
	n := s.EdgeLen[u]
	found := int32(-1)
	for k := int32(0); k < n; k++ {
		if s.EdgeTo[start+k] != v {
			continue
		}
		if !a.isWeakEdge(u, start+k) {
			return start + k
		}
		found = start + k
	}
	if found >= 0 {
		return -1
	}
	return -1
}

// isWeakEdge reports whether edge k of node u is a reference that does not keep
// its target alive.
func (a *Analysis) isWeakEdge(u, k int32) bool {
	s := a.S
	c := s.ClassOf(u)
	if c == nil {
		return false
	}
	name := c.Name
	var weak bool
	switch {
	case strings.HasPrefix(name, "java.lang.ref.WeakReference"),
		strings.HasPrefix(name, "java.lang.ref.SoftReference"),
		strings.HasPrefix(name, "java.lang.ref.PhantomReference"),
		strings.HasPrefix(name, "java.lang.ref.FinalizerReference"),
		strings.HasPrefix(name, "sun.misc.Cleaner"),
		strings.HasPrefix(name, "java.lang.ref.Reference"):
		weak = true
	}
	if !weak {
		return false
	}
	fn := s.EdgeFieldName(u, k)
	switch fn {
	case "referent", "zombie", "discovered", "queue", "unprocessed", "next":
		return true
	}
	return false
}

// PathString renders a root path for reports.
func PathString(p RootPath) string {
	if !p.Found {
		return "<not reachable from any GC root>"
	}
	var b strings.Builder
	b.WriteString(RootTagName(p.RootTag))
	b.WriteString(" → ")
	for i, st := range p.Steps {
		if i > 0 {
			b.WriteString(" → ")
		}
		b.WriteString(st.TypeName)
		if st.Field != "" {
			b.WriteString(".")
			b.WriteString(st.Field)
		}
	}
	if p.Weak {
		b.WriteString("   [weak/soft reference involved]")
	}
	return b.String()
}
