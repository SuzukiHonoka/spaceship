package router

import "testing"

func TestMatchDomainEgressSkipsCIDR(t *testing.T) {
	t.Cleanup(func() {
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	err := SetRoutes(Routes{
		{Sources: []string{"::/0"}, Destination: EgressBlock, MatchType: TypeCIDR},
		{Sources: []string{"direct.example"}, Destination: EgressDirect, MatchType: TypeDomain},
		{Sources: []string{"exact.example"}, Destination: EgressBlock, MatchType: TypeExact},
		{Sources: []string{`^re\.example$`}, Destination: EgressProxy, MatchType: TypeRegex},
		{Destination: EgressProxy, MatchType: TypeDefault},
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		want Egress
		ok   bool
	}{
		{name: "www.direct.example.", want: EgressDirect, ok: true},
		{name: "EXACT.example", want: EgressBlock, ok: true},
		{name: "re.example.", want: EgressProxy, ok: true},
		{name: "other.example", want: EgressProxy, ok: true},
	}
	for _, tc := range cases {
		got, ok := MatchDomainEgress(tc.name)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("MatchDomainEgress(%q) = %q, %v; want %q, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMatchDomainEgressNoMatch(t *testing.T) {
	t.Cleanup(func() {
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if err := SetRoutes(Routes{
		{Sources: []string{"10.0.0.0/8"}, Destination: EgressBlock, MatchType: TypeCIDR},
		{Sources: []string{"only.example"}, Destination: EgressDirect, MatchType: TypeDomain},
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := MatchDomainEgress("missing.example"); ok {
		t.Fatal("CIDR and an unrelated domain matched a name they do not cover")
	}
	got, ok := MatchDomainEgress("only.example.")
	if !ok || got != EgressDirect {
		t.Fatalf("MatchDomainEgress(only.example.) = %q, %v", got, ok)
	}
}
