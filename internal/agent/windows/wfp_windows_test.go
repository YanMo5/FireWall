//go:build windows

package windows

import (
	"testing"
	"unsafe"
)

// TestWFPSizes pins the x64 ABI layouts. A wrong size here corrupts memory when
// fwpuclnt.dll reads the struct, so the sizes are asserted rather than trusted.
func TestWFPSizes(t *testing.T) {
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"FWP_VALUE0", unsafe.Sizeof(fwpValue0{}), 16},
		{"FWP_CONDITION_VALUE0", unsafe.Sizeof(fwpConditionValue0{}), 16},
		{"FWP_RANGE0", unsafe.Sizeof(fwpRange0{}), 32},
		{"FWPM_FILTER_CONDITION0", unsafe.Sizeof(fwpmFilterCondition0{}), 40},
		{"FWPM_ACTION0", unsafe.Sizeof(fwpAction0{}), 24},
		{"FWPM_FILTER0", unsafe.Sizeof(fwpmFilter0{}), 200},
		{"FWPM_SESSION0", unsafe.Sizeof(fwpmSession0{}), 72},
		{"FWPM_SUBLAYER0", unsafe.Sizeof(fwpmSubLayer0{}), 72},
		{"FWPM_PROVIDER0", unsafe.Sizeof(fwpmProvider0{}), 64},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Fatalf("%s size = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// TestRestoreEmptySnapshotRemovesFilters: the first apply has nothing to restore,
// so rollback must not try to build a filter set with an empty default action.
func TestRestoreEmptySnapshotRemovesFilters(t *testing.T) {
	e := &WFPEngine{handle: 1, stateDir: t.TempDir()}
	if err := e.restoreState(wfpState{Version: 1}); err != nil {
		t.Fatalf("restore empty: %v", err)
	}
	if len(e.current.FilterIDs) != 0 || e.current.Default != "" {
		t.Fatalf("state after empty restore = %+v", e.current)
	}
}

// TestWFPOffsets pins the field offsets that a size check alone would miss: two
// wrong layouts can have the same size.
func TestWFPOffsets(t *testing.T) {
	var f fwpmFilter0
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"filter.FilterKey", unsafe.Offsetof(f.FilterKey), 0},
		{"filter.DisplayData", unsafe.Offsetof(f.DisplayData), 16},
		{"filter.Flags", unsafe.Offsetof(f.Flags), 32},
		{"filter.ProviderKey", unsafe.Offsetof(f.ProviderKey), 40},
		{"filter.ProviderData", unsafe.Offsetof(f.ProviderData), 48},
		{"filter.LayerKey", unsafe.Offsetof(f.LayerKey), 64},
		{"filter.SubLayerKey", unsafe.Offsetof(f.SubLayerKey), 80},
		{"filter.Weight", unsafe.Offsetof(f.Weight), 96},
		{"filter.NumFilterConditions", unsafe.Offsetof(f.NumFilterConditions), 112},
		{"filter.FilterCondition", unsafe.Offsetof(f.FilterCondition), 120},
		{"filter.Action", unsafe.Offsetof(f.Action), 128},
		{"filter.Context", unsafe.Offsetof(f.Context), 152},
		{"filter.Reserved", unsafe.Offsetof(f.Reserved), 168},
		{"filter.FilterID", unsafe.Offsetof(f.FilterID), 176},
		{"filter.EffectiveWeight", unsafe.Offsetof(f.EffectiveWeight), 184},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Fatalf("%s offset = %d, want %d", c.name, c.got, c.want)
		}
	}
	var cond fwpmFilterCondition0
	if unsafe.Offsetof(cond.ConditionValue) != 24 {
		t.Fatalf("condition value offset = %d", unsafe.Offsetof(cond.ConditionValue))
	}
}

// TestGUIDLayout proves the platform-neutral GUID converts into the syscall
// layout without reordering the Data4 bytes.
func TestGUIDLayout(t *testing.T) {
	g := wfpGUIDFrom(0x11223344, 0x5566, 0x7788, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	s := toSysGUID(g)
	if s.Data1 != 0x11223344 || s.Data2 != 0x5566 || s.Data3 != 0x7788 {
		t.Fatalf("syscall GUID = %+v", s)
	}
	if s.Data4 != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} {
		t.Fatalf("Data4 = %v", s.Data4)
	}
	if len(keyBytes(&s)) != 16 {
		t.Fatalf("key length = %d", len(keyBytes(&s)))
	}
}
