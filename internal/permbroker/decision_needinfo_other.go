//go:build !linux

package permbroker

import "errors"

// readBeneath has no openat2 on this OS. The caller asks and does not read.
func readBeneath(root, rel string, limit int) ([]byte, error) {
	return nil, errors.New("openat2 is unavailable")
}
