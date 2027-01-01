//go:build android

package ipn

import (
	"github.com/celzero/firestack/intra/protect"
	nbnet "github.com/netbirdio/netbird/client/net"
)

func setNetbirdProtect(ctl protect.Controller, id string) {
	if ctl == nil {
		return
	}
	nbnet.SetAndroidProtectSocketFn(func(fd int32) bool {
		ctl.Protect(id, int(fd))
		return true
	})
}
