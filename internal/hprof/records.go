package hprof

import (
	"fmt"
	"strings"
)

// This file holds the object, class and GC-root record layouts, i.e. the part
// of the parser that differs between dialects. parse.go owns the plumbing
// (records, segments, resynchronisation); here nothing needs to know about
// buffering or where a segment ends.

func heapSubName(tag byte) string {
	if n := HeapSubTagName(tag); n != "" {
		return n
	}
	return RootTagName(tag)
}

// parseSub dispatches one heap sub-record whose full extent is already known to
// be present in src.
func (p *Parser) parseSub(tag byte, src byteSource, pass passKind) error {
	switch tag {
	case SubClassDump:
		return p.parseClassDump(src, pass)
	case SubInstanceDump:
		return p.parseInstance(src, pass)
	case SubObjArrayDump:
		return p.parseObjArray(src, pass)
	case SubPrimArrayDump:
		return p.parsePrimArray(src, pass)
	case SubPrimArrayNoData:
		return p.parsePrimArrayNoData(src, pass)
	case SubHeapDumpInfo:
		return p.parseHeapInfo(src, pass)
	default:
		r, err := p.readRoot(tag, src)
		if err != nil {
			return err
		}
		if pass == passFull {
			p.snap.Roots = append(p.snap.Roots, r)
		}
		return nil
	}
}

// parseHeapInfo reads the Android HPROF_HEAP_DUMP_INFO sub-record, which names
// the heap (app / image / zygote) that following records belong to.
func (p *Parser) parseHeapInfo(src byteSource, pass passKind) error {
	if p.f.Dialect == dialectDalvikShort {
		if _, err := src.u1(); err != nil {
			return err
		}
	} else {
		if _, err := src.u4(); err != nil {
			return err
		}
	}
	id, err := src.id()
	if err != nil {
		return err
	}
	if pass == passFull {
		if name, ok := p.strings[id]; ok {
			if p.heapsSeen == nil {
				p.heapsSeen = map[string]bool{}
			}
			p.heapsSeen[name] = true
		}
	}
	return nil
}

// readRoot decodes any GC root sub-record. Fields a dialect does not carry are
// left zero.
func (p *Parser) readRoot(tag byte, src byteSource) (Root, error) {
	var r Root
	r.Tag = tag
	dv := p.f.Dialect == dialectDalvikShort
	takeID := func() (uint64, error) {
		id, err := src.id()
		r.Node = p.node(id)
		return id, err
	}
	thread := func() error {
		t, err := src.u4()
		r.ThreadSerial = t
		return err
	}
	frame := func() error {
		d, err := src.u4()
		r.FrameDepth = d
		return err
	}
	var err error
	switch tag {
	case SubRootUnknown, SubRootStickyClass, SubRootMonitorUsed,
		SubRootInternedString, SubRootFinalizing, SubRootDebugger,
		SubRootVMInternal, SubRootUnreachable, SubRootReferenceCleanup:
		_, err = takeID()
		return r, err
	case SubRootJNIGlobal:
		if _, err = takeID(); err != nil {
			return r, err
		}
		_, err = src.id() // JNI global ref id
		return r, err
	case SubRootJNILocal, SubRootJavaFrame, SubRootJNIMonitor:
		if _, err = takeID(); err != nil {
			return r, err
		}
		if err = thread(); err != nil {
			return r, err
		}
		if !dv {
			if err = frame(); err != nil {
				return r, err
			}
		}
		return r, nil
	case SubRootNativeStack, SubRootThreadBlock:
		if _, err = takeID(); err != nil {
			return r, err
		}
		err = thread()
		return r, err
	case SubRootThreadObj:
		if _, err = takeID(); err != nil {
			return r, err
		}
		if err = thread(); err != nil {
			return r, err
		}
		if !dv {
			if err = frame(); err != nil { // stack trace serial
				return r, err
			}
		}
		return r, nil
	default:
		return r, fmt.Errorf("unknown heap sub-record tag 0x%02x", tag)
	}
}

// attach installs the edge list of one object. Edges are buffered per record
// and stored as a (start, len) window, which keeps forward references and
// out-of-order definitions correct.
func (p *Parser) attach(idx int32, to []int32, field []int32) {
	if idx < 0 {
		return
	}
	p.snap.EdgeStart[idx] = int32(len(p.snap.EdgeTo))
	p.snap.EdgeLen[idx] = int32(len(to))
	p.snap.EdgeTo = append(p.snap.EdgeTo, to...)
	if p.opts.KeepFieldOrdinals {
		p.snap.EdgeField = append(p.snap.EdgeField, field...)
	}
}

// parseInstance decodes an INSTANCE_DUMP body. Field values are positional, so
// they are read by walking the flattened field list of the whole superclass
// chain, in ART's concrete-class-first order.
func (p *Parser) parseInstance(src byteSource, pass passKind) error {
	objID, err := src.id()
	if err != nil {
		return err
	}
	if p.f.Dialect != dialectDalvikShort {
		if _, err := src.u4(); err != nil { // stack trace serial
			return err
		}
	}
	classID, err := src.id()
	if err != nil {
		return err
	}
	nbytes, err := src.u4()
	if err != nil {
		return err
	}
	if pass != passFull {
		return src.skip(int64(nbytes))
	}
	c := p.classByObjID[classID]
	idx := p.define(objID, KindInstance, classID, 0, 0, 0, c)
	if c == nil {
		if p.missingClasses == nil {
			p.missingClasses = map[uint64]bool{}
		}
		if !p.missingClasses[classID] {
			p.missingClasses[classID] = true
			p.warn("instance 0x%x references class 0x%x which has no CLASS_DUMP record", objID, classID)
		}
		p.stats.UnknownSizeNodes++
		return src.skip(int64(nbytes))
	}
	fields := c.AllInstance
	to := p.ebTo[:0]
	fld := p.ebField[:0]
	consumed := 0
	for k := range fields {
		f := &fields[k]
		fs := int(f.Size)
		if consumed+fs > int(nbytes) {
			break
		}
		if f.Type == TypeObject {
			v, err := src.id()
			if err != nil {
				return err
			}
			if v != 0 && !f.Skip {
				to = append(to, p.node(v))
				fld = append(fld, int32(k)+1)
			}
		} else if err := src.skip(int64(fs)); err != nil {
			return err
		}
		consumed += fs
	}
	if consumed != int(nbytes) {
		p.stats.FieldSizeMismatch++
		// Warn per class, not per instance: a systematic layout surprise would
		// otherwise produce millions of distinct strings.
		p.warn("class %s: field descriptors describe %d bytes but an instance declares %d", c.Name, consumed, nbytes)
	}
	if consumed < int(nbytes) {
		if err := src.skip(int64(int(nbytes) - consumed)); err != nil {
			return err
		}
	}
	p.attach(idx, to, fld)
	p.ebTo, p.ebField = to, fld
	return nil
}

func (p *Parser) parseObjArray(src byteSource, pass passKind) error {
	arrID, err := src.id()
	if err != nil {
		return err
	}
	if p.f.Dialect != dialectDalvikShort {
		if _, err := src.u4(); err != nil {
			return err
		}
	}
	n, err := src.u4()
	if err != nil {
		return err
	}
	arrClassID, err := src.id()
	if err != nil {
		return err
	}
	if pass != passFull {
		return src.skip(int64(n) * int64(p.f.IDSize))
	}
	shallow := uint32(p.arrayShallow(uint64(n), uint64(p.f.IDSize), true))
	idx := p.define(arrID, KindObjArray, arrClassID, shallow, n, 0, p.classByObjID[arrClassID])
	to := p.ebTo[:0]
	fld := p.ebField[:0]
	for i := uint32(0); i < n; i++ {
		v, err := src.id()
		if err != nil {
			return err
		}
		if v != 0 {
			to = append(to, p.node(v))
			fld = append(fld, 0)
		}
	}
	p.attach(idx, to, fld)
	p.ebTo, p.ebField = to, fld
	return nil
}

func (p *Parser) parsePrimArray(src byteSource, pass passKind) error {
	arrID, err := src.id()
	if err != nil {
		return err
	}
	if p.f.Dialect != dialectDalvikShort {
		if _, err := src.u4(); err != nil {
			return err
		}
	}
	n, err := src.u4()
	if err != nil {
		return err
	}
	elemType, err := src.u1()
	if err != nil {
		return err
	}
	es, ok := primSize[elemType]
	if !ok {
		return fmt.Errorf("primitive array 0x%x has unknown element type %d", arrID, elemType)
	}
	if pass == passFull {
		shallow := uint32(p.arrayShallow(uint64(n), uint64(es), false))
		p.define(arrID, KindPrimArray, 0, shallow, n, elemType, nil)
	}
	// Android device writers strip the payload; the element count is still
	// exact, so sizes are unaffected. Detection decides which variant a dump
	// uses by scoring both.
	if !p.f.PrimArrayHasData {
		return nil
	}
	return src.skip(int64(n) * int64(es))
}

// parsePrimArrayNoData handles Android's PRIMITIVE_ARRAY_NODATA_DUMP, which
// always omits the payload.
func (p *Parser) parsePrimArrayNoData(src byteSource, pass passKind) error {
	arrID, err := src.id()
	if err != nil {
		return err
	}
	if p.f.Dialect != dialectDalvikShort {
		if _, err := src.u4(); err != nil {
			return err
		}
	}
	n, err := src.u4()
	if err != nil {
		return err
	}
	elemType, err := src.u1()
	if err != nil {
		return err
	}
	es, ok := primSize[elemType]
	if !ok {
		return fmt.Errorf("primitive array 0x%x has unknown element type %d", arrID, elemType)
	}
	if pass == passFull {
		shallow := uint32(p.arrayShallow(uint64(n), uint64(es), false))
		p.define(arrID, KindPrimArray, 0, shallow, n, elemType, nil)
	}
	return nil
}

// arrayShallow models the in-heap size of an array: header plus data, padded to
// the element alignment.
func (p *Parser) arrayShallow(n, elemSize uint64, isObj bool) uint64 {
	plat := p.opts.Platform
	if isObj {
		elemSize = uint64(p.f.IDSize)
	}
	return alignUp(plat.headerSize()+n*elemSize, plat.elemAlign(elemSize))
}

// parseClassDump decodes CLASS_DUMP in either dialect, on the second pass.
func (p *Parser) parseClassDump(src byteSource, pass passKind) error {
	if pass == passPrescan {
		return p.prescanClassDump(src)
	}
	classObjID, err := src.id()
	if err != nil {
		return err
	}
	dv := p.f.Dialect == dialectDalvikShort
	if !dv {
		if _, err := src.u4(); err != nil { // stack trace serial
			return err
		}
	}
	superID, err := src.id()
	if err != nil {
		return err
	}
	var loaderID uint64
	if !dv {
		if loaderID, err = src.id(); err != nil {
			return err
		}
		for i := 0; i < 4; i++ { // signers, protection domain, 2 reserved
			if _, err := src.id(); err != nil {
				return err
			}
		}
	}
	if _, err := src.u4(); err != nil { // instance size (already known)
		return err
	}
	if !dv {
		cpCount, err := src.u2()
		if err != nil {
			return err
		}
		for i := 0; i < int(cpCount); i++ {
			if _, err := src.u2(); err != nil {
				return err
			}
			if err := skipTypedValue(src, 0); err != nil {
				return err
			}
		}
	}
	c := p.classByObjID[classObjID]
	to := p.ebTo[:0]
	fld := p.ebField[:0]
	var staticSkip []bool
	if c != nil {
		staticSkip = make([]bool, len(c.Static))
		for i := range c.Static {
			staticSkip[i] = c.Static[i].Skip
		}
	}
	// Static fields: object values are references held by the class object,
	// which is how "a static field keeps this alive" chains are built.
	nStatic, err := src.u2()
	if err != nil {
		return err
	}
	for i := 0; i < int(nStatic); i++ {
		if _, err := src.id(); err != nil { // field name string id
			return err
		}
		t, err := src.u1()
		if err != nil {
			return err
		}
		skip := i < len(staticSkip) && staticSkip[i]
		if t == TypeObject {
			v, err := src.id()
			if err != nil {
				return err
			}
			if v != 0 && !skip {
				to = append(to, p.node(v))
				fld = append(fld, int32(i)+1)
			}
		} else {
			sz, ok := primSize[t]
			if !ok {
				return fmt.Errorf("class 0x%x static field has unknown type %d", classObjID, t)
			}
			if err := src.skip(int64(sz)); err != nil {
				return err
			}
		}
	}
	nInst, err := src.u2()
	if err != nil {
		return err
	}
	for i := 0; i < int(nInst); i++ {
		if _, err := src.id(); err != nil { // field name string id
			return err
		}
		if _, err := src.u1(); err != nil { // field type
			return err
		}
	}
	idx := p.node(classObjID)
	if c != nil && c.Idx >= 0 {
		idx = c.Idx
		if int(idx) < len(p.snap.ClassIdx) {
			p.snap.ClassIdx[idx] = c.sliceIdx
		}
	}
	// Superclass and classloader are references too: classloader chains are how
	// classloader leaks are diagnosed.
	if superID != 0 {
		to = append(to, p.node(superID))
		fld = append(fld, 0)
	}
	if loaderID != 0 {
		to = append(to, p.node(loaderID))
		fld = append(fld, 0)
	}
	p.attach(idx, to, fld)
	p.ebTo, p.ebField = to, fld
	return nil
}

func indexOfClass(classes []*Class, c *Class) int {
	if c != nil && c.sliceIdx >= 0 && int(c.sliceIdx) < len(classes) && classes[c.sliceIdx] == c {
		return int(c.sliceIdx)
	}
	for i, x := range classes {
		if x == c {
			return i
		}
	}
	return -1
}

// prescanClassDump reads only the structural part of CLASS_DUMP that the second
// pass needs: the field descriptor tables.
func (p *Parser) prescanClassDump(src byteSource) error {
	classObjID, err := src.id()
	if err != nil {
		return err
	}
	dv := p.f.Dialect == dialectDalvikShort
	if !dv {
		if _, err := src.u4(); err != nil {
			return err
		}
	}
	superID, err := src.id()
	if err != nil {
		return err
	}
	var loaderID uint64
	if !dv {
		if loaderID, err = src.id(); err != nil {
			return err
		}
		for i := 0; i < 4; i++ {
			if _, err := src.id(); err != nil {
				return err
			}
		}
	}
	instSize, err := src.u4()
	if err != nil {
		return err
	}
	if !dv {
		cpCount, err := src.u2()
		if err != nil {
			return err
		}
		for i := 0; i < int(cpCount); i++ {
			if _, err := src.u2(); err != nil {
				return err
			}
			if err := skipTypedValue(src, 0); err != nil {
				return err
			}
		}
	}
	c := &Class{ObjID: classObjID, SuperID: superID, LoaderID: loaderID,
		InstSize: instSize, Idx: -1, SuperIdx: -1, LoaderIdx: -1}
	if old, ok := p.classByObjID[classObjID]; ok && old.NameID != 0 {
		c.NameID = old.NameID
	}
	nStatic, err := src.u2()
	if err != nil {
		return err
	}
	for i := 0; i < int(nStatic); i++ {
		nameID, err := src.id()
		if err != nil {
			return err
		}
		t, err := src.u1()
		if err != nil {
			return err
		}
		c.Static = append(c.Static, FieldInfo{NameID: nameID, Type: t, Size: fieldWidth(t, p.f.IDSize)})
		if err := skipTypedValue(src, t); err != nil {
			return err
		}
	}
	nInst, err := src.u2()
	if err != nil {
		return err
	}
	for i := 0; i < int(nInst); i++ {
		nameID, err := src.id()
		if err != nil {
			return err
		}
		t, err := src.u1()
		if err != nil {
			return err
		}
		c.Declared = append(c.Declared, FieldInfo{NameID: nameID, Type: t, Size: fieldWidth(t, p.f.IDSize)})
	}
	p.classByObjID[classObjID] = c
	return nil
}

// skipTypedValue skips a value of the given type. When the type is unknown (0)
// the type byte is read first, which is how constant pool entries are encoded.
func skipTypedValue(src byteSource, t byte) error {
	if t == 0 {
		var err error
		t, err = src.u1()
		if err != nil {
			return err
		}
	}
	if t == TypeObject {
		_, err := src.id()
		return err
	}
	sz, ok := primSize[t]
	if !ok {
		return fmt.Errorf("unknown value type %d", t)
	}
	return src.skip(int64(sz))
}

func fieldWidth(t byte, idSize int) uint32 {
	if t == TypeObject {
		return uint32(idSize)
	}
	return primSize[t]
}

// isSyntheticArtField reports whether a field name is one of ART's bookkeeping
// fields rather than an application reference.
func isSyntheticArtField(name string) bool {
	return strings.HasPrefix(name, "shadow$") || name == "$staticOverhead"
}

// expectedInstanceSize predicts the object size ART should have recorded, from
// the flattened field list: object header, then the fields with 8-byte
// alignment for long/double, skipping the synthetic fields ART adds on top
// (which are not part of the size it reports).
func expectedInstanceSize(fields []FieldInfo, idSize int, platform Platform) uint32 {
	off := uint32(platform.headerSize())
	for _, f := range fields {
		if isSyntheticArtField(f.Name) {
			continue
		}
		sz := f.Size
		if sz == 8 {
			off = uint32(alignUp(uint64(off), 8))
		}
		off += sz
	}
	return off
}
