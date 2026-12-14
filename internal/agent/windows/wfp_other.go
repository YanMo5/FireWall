//go:build !windows

package windows

import "errors"

// OpenUserlandWFP exists on every platform so cmd/serverfw compiles for Linux
// and macOS. The userland WFP backend is Windows-only by construction.
func OpenUserlandWFP(stateDir string) (DriverClient, error) {
	return nil, errors.New("windowsagent: the userland WFP backend is Windows-only")
}
