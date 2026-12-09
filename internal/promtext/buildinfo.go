package promtext

import "runtime/debug"

// protocolModule is the Connect protocol module whose version names the wire protocol of this build.
const protocolModule = "github.com/ncku-hsulab/hsulab-connect-protocol"

// BuildInfo returns a gauge that is 1, labeled with the protocol module version and the VCS revision of the build
// ("unknown" when the build did not record it).
func BuildInfo(name, help string) *Computed {
	protocol, revision := "unknown", "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == protocolModule {
				protocol = dep.Version
				if dep.Replace != nil {
					protocol = dep.Replace.Version
				}
			}
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				revision = s.Value[:12]
			}
		}
	}
	return NewGaugeVec(name, help, func() []Sample {
		return []Sample{{Values: []string{Label(protocol), Label(revision)}, V: 1}}
	}, "protocol", "revision")
}
