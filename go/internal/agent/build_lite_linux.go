//go:build !cgo

package agent

import "runtime"

var osKey = map[string]string{"amd64": "linux-lite"}[runtime.GOARCH] + map[string]string{"arm64": "linux-arm64"}[runtime.GOARCH]

const hasDesk = false

func watchClipboard() (func() bool, func()) { return func() bool { return false }, func() {} }
