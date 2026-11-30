package accessview

import (
	"strings"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Reduction kinds that change what an AccessView shows (PROTOCOL.md 12.1a, U1-U4). The kinds that
// only change the signed policy (unpublish_route, disable_shared_server) do not appear in the view.
const (
	kindDisableSSH        = "disable_ssh"
	kindDisablePortalCert = "disable_portal_cert"
	kindRemoveService     = "remove_service"
	kindDisableAdmins     = "disable_admins"
	kindRemoveGranteeAcct = "remove_grantee_account"
)

// FoldReductions applies the active reductions of a machine to one entry of a grantee's view. The
// view then shows what the machine enforces: a removed service is gone, ssh is off, and an account
// removed for the grantee is no longer listed.
func FoldReductions(e *Entry, granteeID string, reds []db.MachineReduction) {
	for _, rd := range reds {
		switch rd.Kind {
		case kindDisableSSH:
			e.SSH = false
		case kindDisablePortalCert:
			e.SSHAccounts = []string{}
		case kindRemoveService:
			kept := make([]Service, 0, len(e.Services))
			for _, sv := range e.Services {
				if sv.Name != rd.Target {
					kept = append(kept, sv)
				}
			}
			e.Services = kept
		case kindDisableAdmins:
			if e.GrantID == "admin" {
				e.SSH = false
				e.SSHAccounts = []string{}
			}
		case kindRemoveGranteeAcct:
			gid, account, ok := strings.Cut(rd.Target, ":")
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
