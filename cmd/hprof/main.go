// Command hprof parses Java/Android HPROF heap dumps and finds memory leaks.
//
// It reads .hprof, gzip and raw zlib inputs directly, auto-detects the byte
// order and the record dialect (standard HotSpot, Android 1.0.3 short), builds
// the reference graph, computes the dominator tree and retained sizes, and
// reports per-type growth across several dumps.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"hprofanalyzer/internal/hprof"
)

var (
	flagTop      = flag.Int("top", 30, "number of rows to print")
	flagPlatform = flag.String("platform", "android", "object layout model: android|jvm")
	flagNoFields = flag.Bool("no-field-names", false, "do not retain per-reference field names (saves memory)")
	flagStrict   = flag.Bool("strict", false, "fail instead of analysing the readable prefix of a truncated dump")
	flagByShallow = flag.Bool("by-shallow", false, "histogram: order by shallow size instead of retained size")
	flagID       = flag.String("id", "", "path: object id, 0x-prefixed hex or decimal")
	flagClass    = flag.String("class", "", "path: show chains for instances of this type (substring match)")
	flagLimit     = flag.Int("limit", 3, "path: how many objects to trace")
	flagRawFields = flag.Bool("raw-fields", false, "keep ART synthetic fields (shadow$_klass_, $staticOverhead) in the graph")
)

func usage() {
	fmt.Fprintf(os.Stderr, `hprof - heap dump analyser

usage: hprof <command> [flags] <file.hprof|file.hprof.gz> [more files...]

commands:
  verify      structural report: detected format, record census, sanity checks
  histogram   per-type histogram by retained size
  suspects    leak suspects with the GC-root chain that keeps them alive
  roots       GC root census
  path        reference chain from a GC root to an object (-id or -class)
  class       decoded field table of a class (-class substring), for verifying
              that field descriptors and sizes were read correctly
  diff        growth between two or more dumps (garbage that keeps growing)
  trend       monotonic-growth analysis across three or more dumps
  json        machine-readable report on stdout

flags:
`)
	flag.PrintDefaults()
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		usage()
		return
	}
	flag.CommandLine.Parse(os.Args[2:])
	files := flag.Args()
	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "hprof: %s needs at least one dump file\n\n", cmd)
		usage()
		os.Exit(2)
	}
	opts := hprof.DefaultOptions()
	switch strings.ToLower(*flagPlatform) {
	case "android", "art", "dalvik":
		opts.Platform = hprof.PlatformAndroid
	case "jvm", "hotspot":
		opts.Platform = hprof.PlatformJVM
	default:
		fatalf("unknown -platform %q (want android or jvm)", *flagPlatform)
	}
	opts.KeepFieldOrdinals = !*flagNoFields
	opts.RawFields = *flagRawFields
	opts.Tolerant = !*flagStrict

	switch cmd {
	case "verify", "histogram", "suspects", "roots", "path", "json", "class":
		s := load(files[0], opts)
		switch cmd {
		case "verify":
			s.WriteStats(os.Stdout)
		case "histogram":
			s.WriteHistogram(os.Stdout, *flagTop, *flagByShallow)
		case "suspects":
			s.WriteSuspects(os.Stdout, *flagTop)
		case "roots":
			writeRoots(s)
		case "path":
			writePath(s)
		case "class":
			needle := *flagClass
			if needle == "" && *flagID != "" {
				idv, err := parseID(*flagID)
				if err != nil {
					fatalf("bad -id %q: %v", *flagID, err)
				}
				if c := s.ClassByObjID(idv); c != nil {
					needle = c.Name
				} else {
					fatalf("no class with id 0x%x", idv)
				}
			}
			s.WriteClassInfo(os.Stdout, needle, *flagTop)
		case "json":
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(s.Report(*flagTop)); err != nil {
				fatalf("encoding report: %v", err)
			}
		}
	case "diff":
		if len(files) < 2 {
			fatalf("diff needs two dump files")
		}
		base := load(files[0], opts)
		var last *hprof.Snapshot
		for _, f := range files[1:] {
			cur := load(f, opts)
			r := hprof.CompareSnapshots(base, cur, *flagTop)
			r.Write(os.Stdout, *flagTop)
			fmt.Fprintln(os.Stdout)
			base, last = cur, cur
		}
		_ = last
	case "trend":
		if len(files) < 2 {
			fatalf("trend needs at least two dump files")
		}
		snaps := make([]*hprof.Snapshot, 0, len(files))
		for _, f := range files {
			snaps = append(snaps, load(f, opts))
		}
		hprof.WriteTrend(os.Stdout, hprof.Trend(snaps, *flagTop), snaps)
	default:
		fmt.Fprintf(os.Stderr, "hprof: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func load(path string, opts hprof.Options) *hprof.Snapshot {
	started := time.Now()
	s, err := hprof.ParseFile(path, opts)
	if err != nil {
		fatalf("%v", err)
	}
	st := s.Stats()
	note := ""
	if st.Truncated {
		note = "  [TRUNCATED: analysing the readable prefix]"
	}
	if st.ResyncWarnings > 0 {
		note += fmt.Sprintf("  [%d segment recoveries]", st.ResyncWarnings)
	}
	fmt.Fprintf(os.Stderr, "parsed %s in %s: %s, idSize=%d, %d objects, %d refs, live heap %s%s\n",
		path, time.Since(started).Round(time.Millisecond),
		s.Detected.Version+"/"+s.Detected.ByteOrder+"/"+s.Detected.Dialect,
		s.Detected.IDSize, s.N, len(s.EdgeTo),
		hprof.FormatBytes(hprof.Analyze(s).ReachableShallow), note)
	return s
}

func writeRoots(s *hprof.Snapshot) {
	fmt.Printf("%-24s %-6s %-12s %-13s %s\n", "GC ROOT KIND", "TAG", "ENTRIES", "DISTINCT OBJ", "TARGET KIND")
	fmt.Println(strings.Repeat("-", 96))
	for _, rc := range s.RootCountsByTag() {
		distinct := map[int32]bool{}
		for _, r := range s.Roots {
			if r.Tag == rc.Tag {
				distinct[r.Node] = true
			}
		}
		kinds := map[hprof.ObjectKind]int{}
		for n := range distinct {
			if n >= 0 && int(n) < s.N {
				kinds[s.Kind[n]]++
			}
		}
		best, bestN := hprof.KindUnknown, 0
		for k, n := range kinds {
			if n > bestN {
				best, bestN = k, n
			}
		}
		fmt.Printf("%-24s 0x%02X   %-12s %-13s %s\n", rc.Name, rc.Tag,
			thousands(rc.Count), thousands(int64(len(distinct))), hprof.KindName(best))
	}
	fmt.Println(strings.Repeat("-", 96))
	fmt.Printf("total root entries: %s\n", thousands(int64(len(s.Roots))))
	fmt.Printf("(retained sizes are not summed per root kind: GC root subtrees overlap, so a total would be meaningless)\n")
}

func writePath(s *hprof.Snapshot) {
	a := hprof.Analyze(s)
	var targets []int32
	switch {
	case *flagID != "":
		idv, err := parseID(*flagID)
		if err != nil {
			fatalf("bad -id %q: %v", *flagID, err)
		}
		n := s.NodeOf(idv)
		if n < 0 {
			fatalf("object id 0x%x is not present in the dump", idv)
		}
		targets = []int32{n}
	case *flagClass != "":
		needle := *flagClass
		found := 0
		for i := int32(0); i < int32(s.N) && found < *flagLimit; i++ {
			if s.Kind[i] == hprof.KindSuperRoot {
				continue
			}
			if strings.Contains(s.TypeName(i), needle) {
				targets = append(targets, i)
				found++
			}
		}
		if len(targets) == 0 {
			fatalf("no object of type matching %q", needle)
		}
	default:
		fatalf("path needs -id or -class")
	}
	for _, t := range targets {
		fmt.Printf("object 0x%x  %s  shallow %s  retained %s\n", s.IDs[t], s.NodeName(t),
			hprof.FormatBytes(uint64(s.Shallow[t])), hprof.FormatBytes(a.Retained[t]))
		p := a.ShortestRootPath(t, false, 128)
		fmt.Printf("  %s\n", hprof.PathString(p))
		if !p.Found {
			fmt.Printf("  (if it is unreachable, it is already collectable; a dump that still contains it\n")
			fmt.Printf("   usually means the writer dumped the whole heap, not just live objects)\n")
		}
		fmt.Println()
	}
}

func parseID(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

func thousands(v int64) string {
	s := strconv.FormatInt(v, 10)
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

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "hprof: "+format+"\n", args...)
	os.Exit(1)
}
