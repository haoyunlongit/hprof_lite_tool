package hprof

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// TypeDiff is the growth of one type between two dumps.
type TypeDiff struct {
	Type          string  `json:"type"`
	BaseCount     int64   `json:"base_count"`
	NewCount      int64   `json:"new_count"`
	DeltaCount    int64   `json:"delta_count"`
	BaseRetained  uint64  `json:"base_retained"`
	NewRetained   uint64  `json:"new_retained"`
	DeltaRetained int64   `json:"delta_retained"`
	BaseShallow   uint64  `json:"base_shallow"`
	NewShallow    uint64  `json:"new_shallow"`
	DeltaShallow  int64   `json:"delta_shallow"`
	GrowthPct     float64 `json:"growth_pct"`
}

// DiffReport is the result of comparing two dumps.
//
// A single dump can only tell you what is big; only a comparison can tell you
// what is *growing*, and growth is what a leak is.
type DiffReport struct {
	BaseFile     string     `json:"base_file"`
	NewFile      string     `json:"new_file"`
	BaseHeap     uint64     `json:"base_live_heap"`
	NewHeap      uint64     `json:"new_live_heap"`
	HeapDelta    int64      `json:"heap_delta"`
	Rows         []TypeDiff `json:"rows"`
	Appeared     []string   `json:"appeared"`
	Disappeared  []string   `json:"disappeared"`
	BaseObjects  int64      `json:"base_objects"`
	NewObjects   int64      `json:"new_objects"`
	BaseUnreach  uint64     `json:"base_unreachable"`
	NewUnreach   uint64     `json:"new_unreachable"`
}

// CompareSnapshots diffs two parsed dumps by type name.
func CompareSnapshots(base, new *Snapshot, top int) *DiffReport {
	ab := Analyze(base)
	an := Analyze(new)
	ri := map[string]TypeDiff{}
	for _, g := range base.ClassAggs() {
		d := ri[g.Name]
		d.Type = g.Name
		d.BaseCount = g.Count
		d.BaseRetained = g.Retained
		d.BaseShallow = g.Shallow
		ri[g.Name] = d
	}
	for _, g := range new.ClassAggs() {
		d := ri[g.Name]
		d.Type = g.Name
		d.NewCount = g.Count
		d.NewRetained = g.Retained
		d.NewShallow = g.Shallow
		ri[g.Name] = d
	}
	r := &DiffReport{
		BaseFile:    base.Path,
		NewFile:     new.Path,
		BaseHeap:    ab.ReachableShallow,
		NewHeap:     an.ReachableShallow,
		HeapDelta:   int64(an.ReachableShallow) - int64(ab.ReachableShallow),
		BaseObjects: ab.ReachableObjects,
		NewObjects:  an.ReachableObjects,
		BaseUnreach: ab.UnreachableShallow,
		NewUnreach:  an.UnreachableShallow,
	}
	for name, d := range ri {
		d.DeltaCount = d.NewCount - d.BaseCount
		d.DeltaRetained = int64(d.NewRetained) - int64(d.BaseRetained)
		d.DeltaShallow = int64(d.NewShallow) - int64(d.BaseShallow)
		if d.BaseRetained > 0 {
			d.GrowthPct = float64(d.DeltaRetained) * 100 / float64(d.BaseRetained)
		} else if d.NewRetained > 0 {
			d.GrowthPct = 0
			r.Appeared = append(r.Appeared, name)
		}
		if d.NewCount == 0 && d.BaseCount > 0 {
			r.Disappeared = append(r.Disappeared, name)
		}
		r.Rows = append(r.Rows, d)
	}
	sort.Slice(r.Rows, func(i, j int) bool {
		return r.Rows[i].DeltaRetained > r.Rows[j].DeltaRetained
	})
	sort.Strings(r.Appeared)
	sort.Strings(r.Disappeared)
	if top > 0 && len(r.Rows) > top {
		r.Rows = r.Rows[:top]
	}
	return r
}

// Write prints the growth report.
func (r *DiffReport) Write(w io.Writer, top int) {
	fmt.Fprintf(w, "== heap growth =========================================================\n")
	fmt.Fprintf(w, "  base  %s  %s live, %s objects\n", r.BaseFile, FormatBytes(r.BaseHeap), thousands(r.BaseObjects))
	fmt.Fprintf(w, "  new   %s  %s live, %s objects\n", r.NewFile, FormatBytes(r.NewHeap), thousands(r.NewObjects))
	dir := "grew"
	if r.HeapDelta < 0 {
		dir = "shrank"
	}
	fmt.Fprintf(w, "  delta %s %s (%.1f%%)\n", dir, FormatBytes(uint64(abs64(r.HeapDelta))), pct(uint64(abs64(r.HeapDelta)), r.BaseHeap))
	fmt.Fprintf(w, "\n%-14s %-14s %-11s %-11s %s\n", "Δ RETAINED", "Δ SHALLOW", "Δ COUNT", "GROWTH", "TYPE")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))
	n := 0
	for _, d := range r.Rows {
		if top > 0 && n >= top {
			break
		}
		if d.DeltaRetained == 0 && d.DeltaShallow == 0 && d.DeltaCount == 0 {
			continue
		}
		grow := "-"
		if d.BaseRetained > 0 {
			grow = fmt.Sprintf("%+.1f%%", d.GrowthPct)
		}
		fmt.Fprintf(w, "%-14s %-14s %-11s %-11s %s\n",
			signedBytes(d.DeltaRetained), signedBytes(d.DeltaShallow),
			fmt.Sprintf("%+d", d.DeltaCount), grow, d.Type)
		n++
	}
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))
	fmt.Fprintf(w, "unreachable (already garbage): base %s → new %s\n",
		FormatBytes(r.BaseUnreach), FormatBytes(r.NewUnreach))
	if len(r.Appeared) > 0 {
		fmt.Fprintf(w, "\ntypes present only in the newer dump (%d): %s\n", len(r.Appeared), strings.Join(cap1(r.Appeared, 12), ", "))
	}
}

func cap1(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func signedBytes(v int64) string {
	if v == 0 {
		return "-"
	}
	if v < 0 {
		return "-" + FormatBytes(uint64(-v))
	}
	return "+" + FormatBytes(uint64(v))
}

// ------------------------------------------------------------------- trends

// TrendPoint is one sample of a type's footprint.
type TrendPoint struct {
	File     string `json:"file"`
	Count    int64  `json:"count"`
	Retained uint64 `json:"retained"`
}

// TypeTrend tracks one type across several dumps.
type TypeTrend struct {
	Type      string       `json:"type"`
	Points    []TrendPoint `json:"points"`
	Monotonic bool         `json:"monotonic_growth"`
	// SlopePerDump is the fitted change in retained bytes per dump.
	SlopePerDump int64 `json:"slope_bytes_per_dump"`
	// NetGrowth is last minus first.
	NetGrowth int64 `json:"net_growth"`
}

// Trend analyses three or more dumps for monotonic growth, which is the
// strongest single evidence of a leak available without allocation tracing.
func Trend(snaps []*Snapshot, top int) []TypeTrend {
	if len(snaps) < 2 {
		return nil
	}
	series := map[string][]TrendPoint{}
	order := []string{}
	for _, s := range snaps {
		for _, g := range s.ClassAggs() {
			if _, ok := series[g.Name]; !ok {
				order = append(order, g.Name)
			}
			series[g.Name] = append(series[g.Name], TrendPoint{File: s.Path, Count: g.Count, Retained: g.Retained})
		}
	}
	var out []TypeTrend
	for _, name := range order {
		pts := series[name]
		if len(pts) < len(snaps) {
			// The type is missing from at least one dump; treat absent as zero
			// so that "appeared mid-way" still shows up as growth.
			fixed := make([]TrendPoint, 0, len(snaps))
			idx := 0
			for _, s := range snaps {
				if idx < len(pts) && pts[idx].File == s.Path {
					fixed = append(fixed, pts[idx])
					idx++
				} else {
					fixed = append(fixed, TrendPoint{File: s.Path})
				}
			}
			pts = fixed
		}
		t := TypeTrend{Type: name, Points: pts}
		mono := true
		for i := 1; i < len(pts); i++ {
			if pts[i].Retained < pts[i-1].Retained {
				mono = false
				break
			}
		}
		// With only two samples every increase is trivially "monotonic", so the
		// flag is only meaningful from three samples on.
		t.Monotonic = mono && len(pts) >= 3
		t.NetGrowth = int64(pts[len(pts)-1].Retained) - int64(pts[0].Retained)
		t.SlopePerDump = int64(linearSlope(pts))
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NetGrowth > out[j].NetGrowth })
	if top > 0 && len(out) > top {
		out = out[:top]
	}
	return out
}

// linearSlope fits retained size against the dump index with least squares.
func linearSlope(pts []TrendPoint) float64 {
	n := float64(len(pts))
	if n < 2 {
		return 0
	}
	var sx, sy, sxy, sxx float64
	for i, p := range pts {
		x := float64(i)
		y := float64(p.Retained)
		sx += x
		sy += y
		sxy += x * y
		sxx += x * x
	}
	den := n*sxx - sx*sx
	if den == 0 {
		return 0
	}
	return (n*sxy - sx*sy) / den
}

// WriteTrend prints a multi-dump trend table.
func WriteTrend(w io.Writer, trends []TypeTrend, snaps []*Snapshot) {
	if len(trends) == 0 {
		return
	}
	fmt.Fprintf(w, "== growth trend across %d dumps ========================================\n", len(snaps))
	for i, s := range snaps {
		fmt.Fprintf(w, "  [%d] %s  live %s\n", i, s.Path, FormatBytes(Analyze(s).ReachableShallow))
	}
	fmt.Fprintf(w, "\n%-14s %-13s %-8s %s\n", "NET GROWTH", "PER DUMP", "MONO", "TYPE")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))
	for _, t := range trends {
		if t.NetGrowth <= 0 {
			continue
		}
		mono := "no"
		if t.Monotonic {
			mono = "YES"
		}
		fmt.Fprintf(w, "%-14s %-13s %-8s %s\n", signedBytes(t.NetGrowth), signedBytes(t.SlopePerDump), mono, t.Type)
	}
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 100))
	if len(snaps) < 3 {
		fmt.Fprintf(w, "MONO is only meaningful with 3 or more dumps; with two, use the diff report.\n")
	}
	fmt.Fprintf(w, "A monotonically growing type with a positive slope is a leak candidate; one that also owns a\n")
	fmt.Fprintf(w, "large share of the heap is almost certainly the bug.\n")
}
