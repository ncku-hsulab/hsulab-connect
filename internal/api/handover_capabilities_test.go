package api

import (
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestCapabilitiesOf pins the capability rules: each name follows one access rule, and nothing is granted that the access
// struct does not hold (PROTOCOL.md 12.1b).
func TestCapabilitiesOf(t *testing.T) {
	personal := db.Machine{Kind: kindPersonal}
	lab := db.Machine{Kind: kindLab}
	cases := []struct {
		name string
		a    access
		want []string
	}{
		{"no access", access{machine: personal}, []string{}},
		{"VIEW grant only", access{machine: personal, full: true, perms: []string{permVIEW}}, []string{capViewAll}},
		{
			"owner of a personal machine",
			access{machine: personal, owner: true, full: true, perms: allPerms},
			[]string{capViewAll, capReduce, capSign, capApprove, capHandover},
		},
		{
			"administrator of a personal machine",
			access{machine: personal, admin: true, full: true},
			[]string{capViewAll, capReduce},
		},
		{
			"administrator of a lab machine",
			access{machine: lab, admin: true, full: true},
			[]string{capViewAll, capReduce, capSign, capApprove, capHandover},
		},
		{"lab member without access", access{machine: lab}, []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := capabilitiesOf(c.a)
			if len(got) != len(c.want) {
				t.Fatalf("capabilities %v, want %v", got, c.want)
			}
			for _, w := range c.want {
				if !slices.Contains(got, w) {
					t.Fatalf("capabilities %v, want %v", got, c.want)
				}
			}
		})
	}
}
