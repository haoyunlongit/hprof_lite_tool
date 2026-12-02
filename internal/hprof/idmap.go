package hprof

// idMap maps a 64-bit HPROF identifier to a dense 0..N-1 node index using open
// addressing with linear probing.
//
// Why not map[uint64]int32: a 500 MB Android dump holds several million objects
// and a Go map costs roughly 50 bytes/entry (bucket + key + value + overflow),
// i.e. hundreds of MB and a lot of GC pressure. This table costs 12 bytes per
// slot at any load factor below 0.7 and has a cache-friendly probe sequence.
type idMap struct {
	keys []uint64
	vals []int32 // stores idx+1 so that 0 means "empty slot"
	mask uint64
	n    int
}

func newIDMap(hint int) *idMap {
	size := 1024
	for size < hint*2 {
		size <<= 1
	}
	return &idMap{
		keys: make([]uint64, size),
		vals: make([]int32, size),
		mask: uint64(size - 1),
	}
}

// hashID is splitmix64's finalizer: identifiers from a heap dump are either
// pointer-like (low bits aligned, therefore poorly distributed) or globally
// sequential, so a plain multiply-shift mix is not enough.
func hashID(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func (m *idMap) len() int { return m.n }

// get returns the node index for id, or -1 when absent.
func (m *idMap) get(id uint64) int32 {
	i := hashID(id) & m.mask
	for {
		v := m.vals[i]
		if v == 0 {
			return -1
		}
		if m.keys[i] == id {
			return v - 1
		}
		i = (i + 1) & m.mask
	}
}

// getOrInsert returns the node index for id, inserting idx when the id is new.
// inserted reports whether the entry was created by this call.
func (m *idMap) getOrInsert(id uint64, idx int32) (got int32, inserted bool) {
	i := hashID(id) & m.mask
	for {
		v := m.vals[i]
		if v == 0 {
			m.keys[i] = id
			m.vals[i] = idx + 1
			m.n++
			if m.n*10 >= len(m.vals)*7 {
				m.grow()
			}
			return idx, true
		}
		if m.keys[i] == id {
			return v - 1, false
		}
		i = (i + 1) & m.mask
	}
}

func (m *idMap) grow() {
	oldKeys, oldVals := m.keys, m.vals
	size := len(oldKeys) * 2
	m.keys = make([]uint64, size)
	m.vals = make([]int32, size)
	m.mask = uint64(size - 1)
	m.n = 0
	for i, v := range oldVals {
		if v == 0 {
			continue
		}
		k := oldKeys[i]
		j := hashID(k) & m.mask
		for m.vals[j] != 0 {
			j = (j + 1) & m.mask
		}
		m.keys[j] = k
		m.vals[j] = v
		m.n++
	}
}
