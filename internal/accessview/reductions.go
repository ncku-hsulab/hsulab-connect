package accessview

import (
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// FoldReductions applies the active reductions of a machine to one entry: a removed service is gone, as the machine
// enforces it. The other reductions concern SSH and administrators, which a view does not list.
func FoldReductions(e *Entry, reds []db.AccessChange) {
	for _, rd := range reds {
		if rd.Kind != accesschange.KindRemoveService {
			continue
		}
		kept := make([]Service, 0, len(e.Services))
		for _, sv := range e.Services {
			if sv.Name != rd.Target {
				kept = append(kept, sv)
			}
		}
		e.Services = kept
	}
}
