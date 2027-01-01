package bslab

import "testing"

func TestArenaCustomMax(t *testing.T) {
	const large = 1 << 22
	const small = 1 << 8
	a := New(map[string]any{"max": map[int]int{large: 8, small: 1, 512: 0}})

	bufs := make([][]byte, 8)
	for i := range bufs {
		bufs[i] = a.Get(large)
	}
	for _, buf := range bufs {
		a.Put(buf)
	}
	if got := a.Stat().Values[large]; got[2] != 8 || got[3] != 0 {
		t.Errorf("raised max: queued = %d, lost = %d; want 8, 0", got[2], got[3])
	}

	first, second := a.Get(small), a.Get(small)
	a.Put(first)
	a.Put(second)
	if got := a.Stat().Values[small]; got[2] != 1 || got[3] != 1 {
		t.Errorf("lowered max: queued = %d, lost = %d; want 1, 1", got[2], got[3])
	}
	if got := a.Stat().Values[512][0]; got != (16<<20)/512 {
		t.Errorf("non-positive max: got %d, want default", got)
	}
}
