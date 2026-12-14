//go:build windows

package windows

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/crossguard/crossguard/internal/platform"
)

// FWP data type that is not already in wfp_spec.go.
const fwpTypeUint64 = 4

// toSysGUID converts the platform-neutral GUID into the syscall layout.
func toSysGUID(g wfpGUID) syscall.GUID {
	var out syscall.GUID
	out.Data1 = binary.LittleEndian.Uint32(g[0:4])
	out.Data2 = binary.LittleEndian.Uint16(g[4:6])
	out.Data3 = binary.LittleEndian.Uint16(g[6:8])
	copy(out.Data4[:], g[8:16])
	return out
}

// NTSTATUS/HRESULT values returned by the WFP user-mode API.
const (
	fwpErrFilterNotFound = 0x80320003
	fwpErrAlreadyExists  = 0x80320009
)

// Control codes are not used by the user-mode API; the engine handle is.

// wfpAPI is the fwpuclnt.dll surface. Keeping the procs in one struct makes the
// engine's dependencies explicit and keeps the unsafe code in one file.
type wfpAPI struct {
	dll *syscall.LazyDLL

	engineOpen       *syscall.LazyProc
	engineClose      *syscall.LazyProc
	txnBegin         *syscall.LazyProc
	txnCommit        *syscall.LazyProc
	txnAbort         *syscall.LazyProc
	providerAdd      *syscall.LazyProc
	sublayerAdd      *syscall.LazyProc
	filterAdd        *syscall.LazyProc
	filterDeleteByID *syscall.LazyProc
}

func newWFPAPI() *wfpAPI {
	dll := syscall.NewLazyDLL("fwpuclnt.dll")
	return &wfpAPI{
		dll:              dll,
		engineOpen:       dll.NewProc("FwpmEngineOpen0"),
		engineClose:      dll.NewProc("FwpmEngineClose0"),
		txnBegin:         dll.NewProc("FwpmTransactionBegin0"),
		txnCommit:        dll.NewProc("FwpmTransactionCommit0"),
		txnAbort:         dll.NewProc("FwpmTransactionAbort0"),
		providerAdd:      dll.NewProc("FwpmProviderAdd0"),
		sublayerAdd:      dll.NewProc("FwpmSubLayerAdd0"),
		filterAdd:        dll.NewProc("FwpmFilterAdd0"),
		filterDeleteByID: dll.NewProc("FwpmFilterDeleteById0"),
	}
}

// ---- ABI structs (x64 layouts; asserted by TestWFPSizes) --------------------

type fwpValue0 struct {
	Type  uint32
	_     uint32
	Value uint64
}

type fwpConditionValue0 struct {
	Type  uint32
	_     uint32
	Value uint64
}

type fwpByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

type fwpDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpAction0 struct {
	Type       uint32
	_          uint32
	FilterType syscall.GUID
}

type fwpRange0 struct {
	ValueLow  fwpValue0
	ValueHigh fwpValue0
}

type fwpmFilterCondition0 struct {
	FieldKey       syscall.GUID
	MatchType      uint32
	_              uint32
	ConditionValue fwpConditionValue0
}

type fwpmFilter0 struct {
	FilterKey           syscall.GUID
	DisplayData         fwpDisplayData0
	Flags               uint32
	_                   uint32
	ProviderKey         *syscall.GUID
	ProviderData        fwpByteBlob
	LayerKey            syscall.GUID
	SubLayerKey         syscall.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	_                   uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpAction0
	Context             [2]uint64
	Reserved            *syscall.GUID
	FilterID            uint64
	EffectiveWeight     fwpValue0
}

type fwpmSession0 struct {
	SessionKey           syscall.GUID
	DisplayData          fwpDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessID            uint32
	_                    uint32
	SID                  uintptr
	Username             *uint16
	KernelMode           int32
	_                    uint32
}

type fwpmSubLayer0 struct {
	SubLayerKey  syscall.GUID
	DisplayData  fwpDisplayData0
	Flags        uint32
	_            uint32
	ProviderKey  *syscall.GUID
	ProviderData fwpByteBlob
	Weight       uint16
	_            [6]byte
}

type fwpmProvider0 struct {
	ProviderKey  syscall.GUID
	DisplayData  fwpDisplayData0
	Flags        uint32
	_            uint32
	ProviderData fwpByteBlob
	ServiceName  *uint16
}

// ---- Engine ---------------------------------------------------------------

// WFPEngine is the user-mode Windows Filtering Platform backend. It implements
// DriverClient, so the existing WfpPlane safe-apply state machine is reused.
//
// It does not require the CrossGuard callout driver or a test signing
// certificate: it installs terminating filters through fwpuclnt.dll, which is
// present on every supported Windows version. It does require administrator
// rights (WFP management) and therefore reports a clear error when opened by a
// non-elevated process.
type WFPEngine struct {
	api      *wfpAPI
	handle   uintptr
	stateDir string

	mu         sync.Mutex
	current    wfpState
	snapshots  map[string]wfpState
	staged     *platform.CompiledPolicy
	installing *wfpState
	txActive   bool
	txID       uint64
	seq        uint64
	timer      *time.Timer
	watchdog   string
	closed     bool

	// Display strings must stay alive across the provider/sublayer calls.
	providerName *uint16
	sublayerName *uint16
}

// OpenUserlandWFP opens the WFP engine and creates CrossGuard's provider and
// sublayer. stateDir holds state.json (confirmed rules) and rollback.json (the
// pre-apply snapshot); an empty stateDir defaults to %ProgramData%\CrossGuard\wfp.
func OpenUserlandWFP(stateDir string) (*WFPEngine, error) {
	api := newWFPAPI()
	if err := api.dll.Load(); err != nil {
		return nil, fmt.Errorf("windowsagent: load fwpuclnt.dll: %w", err)
	}
	if stateDir == "" {
		stateDir = filepath.Join(os.Getenv("ProgramData"), "CrossGuard", "wfp")
	}

	var handle uintptr
	session := fwpmSession0{TxnWaitTimeoutInMSec: 5000}
	status, _, _ := api.engineOpen.Call(0, 10 /* RPC_C_AUTHN_WINNT */, 0,
		uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&handle)))
	if status != 0 {
		return nil, fmt.Errorf("windowsagent: FwpmEngineOpen0: %w (administrator rights are required)", syscall.Errno(status))
	}
	e := &WFPEngine{
		api: api, handle: handle, stateDir: stateDir,
		snapshots: map[string]wfpState{},
	}
	if err := e.ensureProviderAndSublayer(); err != nil {
		_, _, _ = api.engineClose.Call(handle)
		return nil, err
	}
	// Create the state directory only after the privilege check: a non-admin
	// operator should see "administrator rights are required", not a mkdir error.
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		_, _, _ = api.engineClose.Call(handle)
		return nil, fmt.Errorf("windowsagent: create wfp state dir %s: %w", stateDir, err)
	}
	if err := e.loadState(); err != nil {
		_, _, _ = api.engineClose.Call(handle)
		return nil, err
	}
	// A rollback file means the previous process died between arming and
	// confirming. Restore it before serving any traffic decision.
	if err := e.recoverRollback(); err != nil {
		_, _, _ = api.engineClose.Call(handle)
		return nil, err
	}
	return e, nil
}

// Close releases the engine handle. Filters persist: deleting them here would
// turn a clean shutdown into a fail-open state. Remove the sublayer/provider
// explicitly when uninstalling.
func (e *WFPEngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.timer != nil {
		e.timer.Stop()
	}
	status, _, _ := e.api.engineClose.Call(e.handle)
	e.handle = 0
	if status != 0 {
		return fmt.Errorf("windowsagent: FwpmEngineClose0: %w", syscall.Errno(status))
	}
	return nil
}

func (e *WFPEngine) ensureProviderAndSublayer() error {
	name, err := syscall.UTF16PtrFromString("CrossGuard userland WFP")
	if err != nil {
		return err
	}
	e.providerName = name
	providerGUID := toSysGUID(wfpProviderKey)
	provider := fwpmProvider0{ProviderKey: providerGUID, DisplayData: fwpDisplayData0{Name: e.providerName}}
	status, _, _ := e.api.providerAdd.Call(e.handle, uintptr(unsafe.Pointer(&provider)), 0)
	if status != 0 && status != fwpErrAlreadyExists {
		return fmt.Errorf("windowsagent: FwpmProviderAdd0: %w (administrator rights are required)", syscall.Errno(status))
	}

	subName, err := syscall.UTF16PtrFromString("CrossGuard policy")
	if err != nil {
		return err
	}
	e.sublayerName = subName
	sublayer := fwpmSubLayer0{
		SubLayerKey: toSysGUID(wfpSubLayerKey),
		DisplayData: fwpDisplayData0{Name: e.sublayerName},
		ProviderKey: &providerGUID,
		Weight:      0xFFFF,
	}
	status, _, _ = e.api.sublayerAdd.Call(e.handle, uintptr(unsafe.Pointer(&sublayer)), 0)
	if status != 0 && status != fwpErrAlreadyExists {
		return fmt.Errorf("windowsagent: FwpmSubLayerAdd0: %w", syscall.Errno(status))
	}
	return nil
}

// ---- DriverClient ---------------------------------------------------------

// Status implements DriverClient.
func (e *WFPEngine) Status(ctx context.Context) (DriverStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.handle == 0 {
		return DriverHalted, nil
	}
	return DriverReady, nil
}

// SnapshotFilters captures the currently confirmed ruleset. The snapshot is the
// state that ArmWatchdog will restore; the filter count is surfaced for the
// audit trail.
func (e *WFPEngine) SnapshotFilters(ctx context.Context) (string, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seq++
	id := fmt.Sprintf("wfp-%d", e.seq)
	e.snapshots[id] = e.current.clone()
	return id, len(e.current.FilterIDs), nil
}

// StagePolicy lets WfpPlane hand the compiled policy to the backend before the
// snapshot. InstallFilters receives only the rule slice, but the backend also
// needs the default action.
func (e *WFPEngine) StagePolicy(p platform.CompiledPolicy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := p
	e.staged = &cp
}

// ArmWatchdog writes the rollback marker and starts the user-mode timer.
func (e *WFPEngine) ArmWatchdog(ctx context.Context, snapshotID string, d time.Duration) (string, error) {
	e.mu.Lock()
	snap, ok := e.snapshots[snapshotID]
	if !ok {
		e.mu.Unlock()
		return "", fmt.Errorf("windowsagent: unknown snapshot %q", snapshotID)
	}
	if err := writeJSONAtomic(filepath.Join(e.stateDir, "rollback.json"), snap); err != nil {
		e.mu.Unlock()
		return "", fmt.Errorf("windowsagent: write rollback marker: %w", err)
	}
	e.seq++
	id := fmt.Sprintf("wd-%d", e.seq)
	e.watchdog = id
	snapshot := snap.clone()
	e.timer = time.AfterFunc(d, func() {
		if err := e.restoreState(snapshot); err != nil {
			// The timer cannot report to a caller. Keep the rollback file so the
			// next start retries; the current filters stay in place (fail-closed).
			return
		}
	})
	e.mu.Unlock()
	return id, nil
}

// DisarmWatchdog stops the timer and removes the rollback marker.
func (e *WFPEngine) DisarmWatchdog(ctx context.Context, watchdogID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if watchdogID != e.watchdog {
		return fmt.Errorf("windowsagent: unknown watchdog %q", watchdogID)
	}
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.watchdog = ""
	_ = os.Remove(filepath.Join(e.stateDir, "rollback.json"))
	return nil
}

// BeginTransaction starts a WFP transaction.
func (e *WFPEngine) BeginTransaction(ctx context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.txActive {
		return "", errors.New("windowsagent: a transaction is already active")
	}
	status, _, _ := e.api.txnBegin.Call(e.handle, 0)
	if status != 0 {
		return "", fmt.Errorf("windowsagent: FwpmTransactionBegin0: %w", syscall.Errno(status))
	}
	e.txActive = true
	e.seq++
	e.txID = e.seq
	return fmt.Sprintf("tx-%d", e.txID), nil
}

// InstallFilters deletes the previously installed filters and adds the new
// rules inside the open transaction. The candidate state is only published on
// commit.
func (e *WFPEngine) InstallFilters(ctx context.Context, tx string, rules []platform.CompiledRule) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.txActive {
		return errors.New("windowsagent: InstallFilters outside a transaction")
	}
	if e.staged == nil {
		return errors.New("windowsagent: no staged policy; WfpPlane must call StagePolicy first")
	}
	pol := *e.staged
	candidate := wfpState{
		Version: 1, Policy: pol.PolicyName, PolicyVersion: pol.Version,
		Default: pol.Default, Rules: append([]platform.CompiledRule(nil), rules...),
		At: time.Now().UTC(),
	}
	if err := e.deleteFiltersLocked(e.current.FilterIDs); err != nil {
		return err
	}
	fs, err := buildWFPFilters(platform.CompiledPolicy{
		PolicyName: pol.PolicyName, Version: pol.Version, Platform: platform.TargetWindows,
		Default: pol.Default, Rules: rules,
	})
	if err != nil {
		return err
	}
	ids, err := e.addFiltersLocked(fs)
	if err != nil {
		return err
	}
	candidate.FilterIDs = ids
	e.installing = &candidate
	return nil
}

// CommitTransaction publishes the candidate state and persists it.
func (e *WFPEngine) CommitTransaction(ctx context.Context, tx string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.txActive || e.installing == nil {
		return errors.New("windowsagent: commit without an installed candidate")
	}
	status, _, _ := e.api.txnCommit.Call(e.handle)
	if status != 0 {
		return fmt.Errorf("windowsagent: FwpmTransactionCommit0: %w", syscall.Errno(status))
	}
	e.current = e.installing.clone()
	e.installing = nil
	e.txActive = false
	return writeJSONAtomic(filepath.Join(e.stateDir, "state.json"), e.current)
}

// AbortTransaction rolls the WFP transaction back; filters are unchanged.
func (e *WFPEngine) AbortTransaction(ctx context.Context, tx string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.txActive {
		return nil
	}
	status, _, _ := e.api.txnAbort.Call(e.handle)
	e.txActive = false
	e.installing = nil
	if status != 0 {
		return fmt.Errorf("windowsagent: FwpmTransactionAbort0: %w", syscall.Errno(status))
	}
	return nil
}

// RestoreSnapshot replaces the live filters with the snapshot's rules.
func (e *WFPEngine) RestoreSnapshot(ctx context.Context, snapshotID string) error {
	e.mu.Lock()
	snap, ok := e.snapshots[snapshotID]
	e.mu.Unlock()
	if !ok {
		return fmt.Errorf("windowsagent: unknown snapshot %q", snapshotID)
	}
	return e.restoreState(snap)
}

// ---- internals ------------------------------------------------------------

func (e *WFPEngine) restoreState(snap wfpState) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.handle == 0 {
		return errors.New("windowsagent: engine is closed")
	}
	if e.txActive {
		return errors.New("windowsagent: cannot restore a snapshot while an apply transaction is open")
	}
	// Nothing was installed yet: the restore is a state reset, not a WFP call.
	if snap.Default == "" && len(snap.Rules) == 0 && len(e.current.FilterIDs) == 0 {
		e.current = wfpState{Version: 1, At: time.Now().UTC()}
		if e.timer != nil {
			e.timer.Stop()
			e.timer = nil
		}
		_ = os.Remove(filepath.Join(e.stateDir, "rollback.json"))
		return writeJSONAtomic(filepath.Join(e.stateDir, "state.json"), e.current)
	}
	// Restore is atomic: a failure halfway through must not leave half of the
	// old policy and half of the new one live.
	status, _, _ := e.api.txnBegin.Call(e.handle, 0)
	if status != 0 {
		return fmt.Errorf("windowsagent: begin restore transaction: %w", syscall.Errno(status))
	}
	abort := func(err error) error {
		_, _, _ = e.api.txnAbort.Call(e.handle)
		return err
	}
	if err := e.deleteFiltersLocked(e.current.FilterIDs); err != nil {
		return abort(err)
	}
	// The first apply has no pre-CrossGuard policy to restore: the snapshot is
	// empty. Rolling back means removing our filters (the host returns to its
	// pre-install Windows firewall state), not building a filter set with an
	// empty default action.
	var ids []uint64
	if !(snap.Default == "" && len(snap.Rules) == 0) {
		fs, err := buildWFPFilters(platform.CompiledPolicy{
			PolicyName: snap.Policy, Version: snap.PolicyVersion, Platform: platform.TargetWindows,
			Default: snap.Default, Rules: snap.Rules,
		})
		if err != nil {
			return abort(err)
		}
		ids, err = e.addFiltersLocked(fs)
		if err != nil {
			return abort(err)
		}
	}
	status, _, _ = e.api.txnCommit.Call(e.handle)
	if status != 0 {
		return fmt.Errorf("windowsagent: commit restore transaction: %w", syscall.Errno(status))
	}
	if snap.Default == "" && len(snap.Rules) == 0 {
		e.current = wfpState{Version: 1, At: time.Now().UTC()}
	} else {
		snap.FilterIDs = ids
		e.current = snap.clone()
	}
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	_ = os.Remove(filepath.Join(e.stateDir, "rollback.json"))
	return writeJSONAtomic(filepath.Join(e.stateDir, "state.json"), e.current)
}

// deleteFiltersLocked removes the given filter IDs. A missing filter is not an
// error: the previous state may have been cleaned by an operator.
func (e *WFPEngine) deleteFiltersLocked(ids []uint64) error {
	for _, id := range ids {
		status, _, _ := e.api.filterDeleteByID.Call(e.handle, uintptr(id))
		if status != 0 && uint32(status) != fwpErrFilterNotFound {
			return fmt.Errorf("windowsagent: FwpmFilterDeleteById0(%d): %w", id, syscall.Errno(status))
		}
	}
	return nil
}

// addFiltersLocked adds errTerminating filters and returns their IDs. Every
// range condition allocates an FWP_RANGE0; the slice keeps the pointers alive
// until FwpmFilterAdd0 returns.
func (e *WFPEngine) addFiltersLocked(filters []wfpFilter) ([]uint64, error) {
	ids := make([]uint64, 0, len(filters))
	var keepAlive []any
	for _, spec := range filters {
		conds := make([]fwpmFilterCondition0, 0, len(spec.Conditions))
		for _, c := range spec.Conditions {
			cond := fwpmFilterCondition0{
				FieldKey:  toSysGUID(c.Field),
				MatchType: c.Match,
			}
			if c.Match == fwpMatchRange {
				rng := &fwpRange0{
					ValueLow:  fwpValue0{Type: c.Type, Value: c.Lo},
					ValueHigh: fwpValue0{Type: c.Type, Value: c.Hi},
				}
				keepAlive = append(keepAlive, rng)
				cond.ConditionValue = fwpConditionValue0{Type: fwpTypeRange, Value: uint64(uintptr(unsafe.Pointer(rng)))}
			} else {
				cond.ConditionValue = fwpConditionValue0{Type: c.Type, Value: c.Lo}
			}
			conds = append(conds, cond)
		}
		provider := toSysGUID(wfpProviderKey)
		layer := toSysGUID(spec.Layer)
		var condPtr *fwpmFilterCondition0
		if len(conds) > 0 {
			condPtr = &conds[0]
			keepAlive = append(keepAlive, conds)
		}
		var key syscall.GUID
		if _, err := rand.Read(keyBytes(&key)); err != nil {
			return nil, fmt.Errorf("windowsagent: filter key: %w", err)
		}
		filter := fwpmFilter0{
			FilterKey:           key,
			ProviderKey:         &provider,
			LayerKey:            layer,
			SubLayerKey:         toSysGUID(wfpSubLayerKey),
			Weight:              fwpValue0{Type: fwpTypeUint64, Value: spec.Weight},
			NumFilterConditions: uint32(len(conds)),
			FilterCondition:     condPtr,
			Action:              fwpAction0{Type: spec.Action},
		}
		var id uint64
		status, _, _ := e.api.filterAdd.Call(e.handle, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id)))
		if status != 0 {
			return nil, fmt.Errorf("windowsagent: FwpmFilterAdd0(%s): %w", spec.RuleID, syscall.Errno(status))
		}
		ids = append(ids, id)
	}
	_ = keepAlive
	return ids, nil
}

func keyBytes(g *syscall.GUID) []byte {
	return (*[16]byte)(unsafe.Pointer(g))[:]
}

func (e *WFPEngine) loadState() error {
	raw, err := os.ReadFile(filepath.Join(e.stateDir, "state.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("windowsagent: read wfp state: %w", err)
	}
	s, err := decodeState(raw)
	if err != nil {
		return err
	}
	e.current = s
	return nil
}

func (e *WFPEngine) recoverRollback() error {
	path := filepath.Join(e.stateDir, "rollback.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("windowsagent: read rollback marker: %w", err)
	}
	snap, err := decodeState(raw)
	if err != nil {
		return err
	}
	if err := e.restoreState(snap); err != nil {
		return fmt.Errorf("windowsagent: recover rollback: %w", err)
	}
	return nil
}

func writeJSONAtomic(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
