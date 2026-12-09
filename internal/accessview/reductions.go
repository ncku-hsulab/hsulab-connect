package accessview

import (
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// FoldReductions applies the active reductions of a machine to one entry of a grantee's view. The
// view then shows what the machine enforces: a removed service is gone, ssh is off, and an account
// removed for the grantee is no longer listed.
func FoldReductions(e *Entry, granteeID string, reds []db.AccessChange) {
	for _, rd := range reds {
		switch rd.Kind {
		case accesschange.KindDisableSSH:
			e.SSH = false
		case accesschange.KindDisablePortalCert:
			e.SSHAccounts = []string{}
		case accesschange.KindRemoveService:
			kept := make([]Service, 0, len(e.Services))
			for _, sv := range e.Services {
				if sv.Name != rd.Target {
					kept = append(kept, sv)
				}
			}
			e.Services = kept
		case accesschange.KindDisableAdmins:
			if e.GrantID == "admin" {
				e.SSH = false
				e.SSHAccounts = []string{}
			}
		case accesschange.KindRemoveGranteeAccount:
			gid, account, ok := accesschange.GranteeOf(rd.Target)
			if ok && gid == granteeID {
				kept := make([]string, 0, len(e.SSHAccounts))
				for _, a := range e.SSHAccounts {
					if a != account {
						kept = append(kept, a)
					}
				}
				e.SSHAccounts = kept
			}
		}
	}
}
