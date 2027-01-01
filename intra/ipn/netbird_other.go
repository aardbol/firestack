//go:build !android

package ipn

import "github.com/celzero/firestack/intra/protect"

func setNetbirdProtect(_ protect.Controller, _ string) {}
