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

func TestPrivacySettingsAndGrantDuration(t *testing.T) {
	p := mcpserver.Policy{Version: 2, Sites: map[string]mcpserver.SiteRule{}}
	if err := changeGrants(&p, "settings", []string{"defaultLevel=3", "defaultGrantMinutes=-1", "scriptAccess=read-only"}); err != nil {
		t.Fatal(err)
	}
	if err := changeGrants(&p, "grant", []string{"a.test"}); err != nil {
		t.Fatal(err)
	}
	if err := changeGrants(&p, "set", []string{"b.test=1", "c.test=2"}); err != nil {
		t.Fatal(err)
	}
	if p.Level("unknown.test") != 3 || p.Sites["a.test"].Until != -1 || p.Sites["b.test"].Until != -1 || p.Sites["c.test"].Until != -1 || p.ScriptAccess != "read-only" {
		t.Fatal(p)
	}
}

func TestUnrestrictedBrowserToolsSetting(t *testing.T) {
	p := mcpserver.Policy{Version: 2}
	if err := changeGrants(&p, "settings", []string{"unrestrictedBrowserTools=true"}); err != nil || !p.UnrestrictedBrowserTools {
		t.Fatal(err, p)
	}
	if err := changeGrants(&p, "settings", []string{"unrestrictedBrowserTools=maybe"}); err == nil {
		t.Fatal("invalid boolean accepted")
	}
	if err := changeGrants(&p, "settings", []string{"unrestrictedBrowserTools=false"}); err != nil || p.UnrestrictedBrowserTools {
		t.Fatal(err, p)
	}
}
