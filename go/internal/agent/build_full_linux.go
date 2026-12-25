//go:build cgo

package agent

import "opsreach/internal/platform"

const (
	osKey   = "linux"
	hasDesk = true
)

func watchClipboard() (func() bool, func()) { return platform.WatchClipboard() }
