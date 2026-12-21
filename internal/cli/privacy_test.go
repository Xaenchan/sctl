package cli

import (
	"testing"

	"github.com/scriptscat/sctl/internal/client/mcpserver"
)

func TestPrivacyRules(t *testing.T) {
	p := mcpserver.Policy{Version: 2, Sites: map[string]mcpserver.SiteRule{}}
	if err := changeGrants(&p, "set", []string{"a.test=1:90000", "b.test=5:-1"}); err != nil {
		t.Fatal(err)
	}
	if p.Level("a.test") != 1 || p.Level("b.test") != 5 {
		t.Fatal(p.Sites)
	}
	if err := changeGrants(&p, "set", []string{"a.test=2:90001"}); err == nil {
		t.Fatal("over limit")
	}
	if err := changeGrants(&p, "revoke", []string{"/all"}); err != nil || p.Level("a.test") != 2 || p.Level("b.test") != 5 {
		t.Fatal("revocation changed blocks")
	}
}
