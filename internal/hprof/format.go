// Package hprof implements a streaming reader and memory-leak analyzer for
// Java/Android HPROF binary heap dumps ("JAVA PROFILE 1.0.1/1.0.2/1.0.3").
//
// The format reference is the HotSpot writer in the JDK:
//
//	jdk.hotspot.agent/sun/jvm/hotspot/utilities/HeapHprofBinWriter.java
//
// plus the Android/Dalvik variant implemented by hprof-conv and ahat.
package hprof

import "fmt"

// Format version strings found in the file header (NUL terminated).
const (
	Version101 = "JAVA PROFILE 1.0.1"
	Version102 = "JAVA PROFILE 1.0.2"
	Version103 = "JAVA PROFILE 1.0.3"
)

// Top-level record tags.
const (
	TagStringUTF8      = 0x01
	TagLoadClass       = 0x02
	TagUnloadClass     = 0x03
	TagStackFrame      = 0x04
	TagStackTrace      = 0x05
	TagAllocSites      = 0x06 // defined by the format, never written by HotSpot
	TagHeapSummary     = 0x07 // defined by the format, never written by HotSpot
	TagStartThread     = 0x0A
	TagEndThread       = 0x0B
	TagHeapDump        = 0x0C // 1.0.1 style, single record
	TagCPUSamples      = 0x0D
	TagControlSettings = 0x0E
	TagHeapDumpSegment = 0x1C // 1.0.2 style, chunked
	TagHeapDumpEnd     = 0x2C // 1.0.2 style, terminates the heap dump
)

// Heap-dump sub-record tags (only valid inside a 0x0C / 0x1C record body).
const (
	SubRootUnknown          = 0xFF
	SubRootJNIGlobal        = 0x01
	SubRootJNILocal         = 0x02
	SubRootJavaFrame        = 0x03
	SubRootNativeStack      = 0x04
	SubRootStickyClass      = 0x05
	SubRootThreadBlock      = 0x06
	SubRootMonitorUsed      = 0x07
	SubRootThreadObj        = 0x08
	SubRootInternedString   = 0x89 // Android
	SubRootFinalizing       = 0x8A // Android
	SubRootDebugger         = 0x8B // Android
	SubRootReferenceCleanup = 0x8C // Android
	SubRootVMInternal       = 0x8D // Android
	SubRootJNIMonitor        = 0x8E // Android
	SubRootUnreachable      = 0x90 // Dalvik

	SubHeapDumpInfo      = 0xFE // Android: u1 heap type + id heap name string
	SubClassDump         = 0x20
	SubInstanceDump      = 0x21
	SubObjArrayDump      = 0x22
	SubPrimArrayDump     = 0x23
	SubPrimArrayNoData   = 0xC3 // Android: element data stripped by the writer
)

// Field type codes used by CLASS_DUMP field descriptors and PRIM_ARRAY_DUMP.
const (
	TypeArray   = 1 // only meaningful as an array element type marker
	TypeObject  = 2
	TypeBoolean = 4
	TypeChar    = 5
	TypeFloat   = 6
	TypeDouble  = 7
	TypeByte    = 8
	TypeShort   = 9
	TypeInt     = 10
	TypeLong    = 11
)

// primSize maps a field/element type code to its width in bytes.
// Type 2 (object) and 1 (array) are identifiers, not primitives.
var primSize = map[byte]uint32{
	TypeBoolean: 1,
	TypeChar:    2,
	TypeFloat:   4,
	TypeDouble:  8,
	TypeByte:    1,
	TypeShort:   2,
	TypeInt:     4,
	TypeLong:    8,
}

func primSizeOf(t byte) uint32 { return primSize[t] }

// FieldTypeName renders a type code for reports.
func FieldTypeName(t byte) string {
	switch t {
	case TypeObject:
		return "object"
	case TypeBoolean:
		return "boolean"
	case TypeChar:
		return "char"
	case TypeFloat:
		return "float"
	case TypeDouble:
		return "double"
	case TypeByte:
		return "byte"
	case TypeShort:
		return "short"
	case TypeInt:
		return "int"
	case TypeLong:
		return "long"
	default:
		return fmt.Sprintf("type#%d", t)
	}
}

var recordTagNames = map[byte]string{
	TagStringUTF8:      "STRING_IN_UTF8",
	TagLoadClass:       "LOAD_CLASS",
	TagUnloadClass:     "UNLOAD_CLASS",
	TagStackFrame:      "STACK_FRAME",
	TagStackTrace:      "STACK_TRACE",
	TagAllocSites:      "ALLOC_SITES",
	TagHeapSummary:     "HEAP_SUMMARY",
	TagStartThread:     "START_THREAD",
	TagEndThread:       "END_THREAD",
	TagHeapDump:        "HEAP_DUMP",
	TagCPUSamples:      "CPU_SAMPLES",
	TagControlSettings: "CONTROL_SETTINGS",
	TagHeapDumpSegment: "HEAP_DUMP_SEGMENT",
	TagHeapDumpEnd:     "HEAP_DUMP_END",
}

// RecordTagName returns a human name for a top-level record tag.
func RecordTagName(tag byte) string {
	if n, ok := recordTagNames[tag]; ok {
		return n
	}
	return fmt.Sprintf("UNKNOWN(0x%02X)", tag)
}

var rootTagNames = map[byte]string{
	SubRootUnknown:          "ROOT_UNKNOWN",
	SubRootJNIGlobal:        "ROOT_JNI_GLOBAL",
	SubRootJNILocal:         "ROOT_JNI_LOCAL",
	SubRootJavaFrame:        "ROOT_JAVA_FRAME",
	SubRootNativeStack:      "ROOT_NATIVE_STACK",
	SubRootStickyClass:      "ROOT_STICKY_CLASS",
	SubRootThreadBlock:      "ROOT_THREAD_BLOCK",
	SubRootMonitorUsed:      "ROOT_MONITOR_USED",
	SubRootThreadObj:        "ROOT_THREAD_OBJ",
	SubRootInternedString:   "ROOT_INTERNED_STRING",
	SubRootFinalizing:       "ROOT_FINALIZING",
	SubRootDebugger:         "ROOT_DEBUGGER",
	SubRootReferenceCleanup: "ROOT_REFERENCE_CLEANUP",
	SubRootVMInternal:       "ROOT_VM_INTERNAL",
	SubRootJNIMonitor:       "ROOT_JNI_MONITOR",
	SubRootUnreachable:      "ROOT_UNREACHABLE",
}

// RootTagName returns a human name for a GC root sub-record tag.
func RootTagName(tag byte) string {
	if n, ok := rootTagNames[tag]; ok {
		return n
	}
	return fmt.Sprintf("ROOT_UNKNOWN_TAG(0x%02X)", tag)
}

// heapSubTagNames covers the non-root heap sub-records.
var heapSubTagNames = map[byte]string{
	SubClassDump:       "CLASS_DUMP",
	SubInstanceDump:    "INSTANCE_DUMP",
	SubObjArrayDump:    "OBJ_ARRAY_DUMP",
	SubPrimArrayDump:   "PRIM_ARRAY_DUMP",
	SubPrimArrayNoData: "PRIM_ARRAY_NODATA_DUMP",
	SubHeapDumpInfo:    "HEAP_DUMP_INFO",
}

// HeapSubTagName returns a human name for a heap sub-record tag, or "" when the
// tag is not a known object record.
func HeapSubTagName(tag byte) string { return heapSubTagNames[tag] }

// Platform selects heap-size modelling constants.
type Platform string

const (
	// PlatformAndroid models ART/Dalvik object layout (4 byte klass ref,
	// 4 byte monitor word, 4 byte array length).
	PlatformAndroid Platform = "android"
	// PlatformJVM models HotSpot with compressed oops (16 byte array header).
	PlatformJVM Platform = "jvm"
)

// ObjectKind classifies a node in the reference graph.
type ObjectKind uint8

const (
	KindUnknown   ObjectKind = 0 // referenced but never defined (truncated dump)
	KindInstance  ObjectKind = 1
	KindObjArray  ObjectKind = 2
	KindPrimArray ObjectKind = 3
	KindClass     ObjectKind = 4 // the java.lang.Class object of a class
	KindSuperRoot ObjectKind = 5 // synthetic root of the dominator tree
)

// KindName renders an ObjectKind.
func KindName(k ObjectKind) string {
	switch k {
	case KindInstance:
		return "instance"
	case KindObjArray:
		return "object[]"
	case KindPrimArray:
		return "prim[]"
	case KindClass:
		return "class"
	case KindSuperRoot:
		return "super-root"
	default:
		return "unknown"
	}
}

// arrays are laid out as: header bytes, then element data, padded so that the
// total size is a multiple of the element alignment. This mirrors ART
// (mirror::Array = klass pointer + length = 8 bytes) and, with headerSize=16,
// HotSpot with compressed oops (8 byte mark word + 4 byte klass + padding).
func alignUp(v, align uint64) uint64 {
	if align <= 1 {
		return v
	}
	return (v + align - 1) &^ (align - 1)
}

func (p Platform) headerSize() uint64 {
	if p == PlatformJVM {
		return 16
	}
	// ART: mirror::Array holds a 4-byte compressed klass reference and a
	// 4-byte length, so data starts at offset 8. This is also consistent with
	// the instance sizes ART writes, which include the same 8-byte object
	// header (klass + monitor).
	return 8
}

func (p Platform) elemAlign(elemSize uint64) uint64 {
	if p == PlatformJVM {
		return 8
	}
	if elemSize == 8 {
		return 8
	}
	return 4
}

// classObjShallow is the assumed shallow size of a java.lang.Class object. The
// HPROF format does not record it (CLASS_DUMP carries only instanceSize of
// instances), so it is an approximation that never affects retained-size
// ranking meaningfully.
func (p Platform) classObjShallow() uint64 {
	if p == PlatformJVM {
		return 32
	}
	return 16
}
