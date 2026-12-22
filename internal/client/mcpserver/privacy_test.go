package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptscat/sctl/internal/client/control"
)

func TestPrivacyBoundary(t *testing.T) {
	f := &fakeCaller{result: control.CallResult{OK: true, Result: json.RawMessage(`{"tabs":[{"tabId":4,"url":"https://login.example.org/a"},{"tabId":5,"url":"https://test.example.org/a?token=hidden"}]}`)}}
	path := filepath.Join(t.TempDir(), "private.json")
	g := &privateCaller{BridgeCaller: f, path: path}
	ctx := context.Background()
	call := func(action, input string) control.CallResult {
		r, _ := g.Call(ctx, action, control.Target{}, json.RawMessage(input), nil)
		return r
	}
	if call("tabs.list", "{}").OK {
		t.Fatal("missing policy")
	}
	p := Policy{Version: 1, Blocked: []string{"login.example.org"}, Protected: []string{"private-id"}, Scope: "*", Until: time.Now().Unix() + 300}
	save := func() {
		if err := SavePolicy(path, p); err != nil {
			t.Fatal(err)
		}
	}
	save()
	r := call("tabs.list", "{}")
	if !r.OK || strings.Contains(string(r.Result), "hidden") || strings.Contains(string(r.Result), "login.") || !strings.Contains(string(r.Result), "test.") {
		t.Fatal(string(r.Result))
	}
	for _, a := range []string{"scripts.source.get", "scripts.edit.request", "cookies.list", "scripts.install.request"} {
		if call(a, `{"uuid":"private-id","code":"abc"}`).OK {
			t.Fatal(a)
		}
	}
	if len(f.actions) != 1 {
		t.Fatal(f.actions)
	}
	page := func(id int, action string) bool {
		r, _ := g.Page(ctx, control.PageRequest{TabID: &id, Action: action, Input: json.RawMessage("{}")})
		return r.OK
	}
	if page(4, "eval") || len(f.pages) != 0 || !page(5, "eval") {
		t.Fatal("grant scope")
	}
	p.Until = 1
	save()
	if !page(5, "eval") || !page(5, "screenshot") || !page(5, "debug.network") {
		t.Fatal("expiry")
	}
	p.ReadOnly = true
	save()
	if page(5, "eval") || page(5, "click") || call("scripts.toggle.request", `{"uuid":"ok"}`).OK {
		t.Fatal("read only")
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if call("scripts.list", "{}").OK {
		t.Fatal("bad policy")
	}
}

func TestFilter(t *testing.T) {
	p := Policy{Version: 1, DefaultLevel: 2, DefaultGrantMinutes: 30, ScriptAccess: "inherit", Blocked: []string{"*.private.test"}, Patterns: []string{`invoice-[0-9]+`}, Protected: []string{"private-id"}}
	if e := p.validate(); e != nil {
		t.Fatal(e)
	}
	r, _ := p.finish(control.CallResult{OK: true, Result: json.RawMessage(`{"scripts":[{"uuid":"private-id","name":"hidden"}],"records":[{"pageUrl":"https://a.private.test/","text":"hidden"},{"url":"https://ok.test/?key=hidden","text":"Bearer hidden invoice-123","requestHeaders":{"X-Custom":"hidden","Content-Type":"text/plain"},"requestBody":{"body":"hidden"},"password":"hidden"}]}`)}, nil, false)
	if !r.OK || strings.Contains(string(r.Result), "hidden") || strings.Contains(string(r.Result), "invoice-123") || !strings.Contains(string(r.Result), "text/plain") {
		t.Fatal(string(r.Result))
	}
	if matches("badexample.org", "*.example.org") || matches("example.org", "*.example.org") || !matches("a.b.example.org", "*.example.org") {
		t.Fatal("host boundary")
	}
}

func TestIndependentSiteExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sctl-privacy.json")
	p := Policy{Version: 1, Blocked: []string{"private.example.org"}, Grants: map[string]Expiry{"*.example.org": -1, "expired.test": 1, "live.test": Expiry(time.Now().Unix() + 600)}}
	if err := SavePolicy(path, p); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPolicy(path)
	if err != nil || loaded.Level("a.example.org") != 2 || loaded.Level("private.example.org") != 5 || loaded.Level("expired.test") != 2 || loaded.Level("live.test") != 2 {
		t.Fatal(err, loaded)
	}
}

func TestSiteLevels(t *testing.T) {
	p := Policy{Version: 2, DefaultLevel: 2, DefaultGrantMinutes: 30, ScriptAccess: "inherit", Sites: map[string]SiteRule{"*.example.org": {3, -1}, "app.example.org": {1, -1}, "expired.org": {5, 1}}}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	if p.Level("app.example.org") != 1 || p.Level("other.example.org") != 3 || p.Level("expired.org") != 2 {
		t.Fatal("specificity or expiry")
	}
	p.Sites["*"] = SiteRule{5, -1}
	if p.Level("app.example.org") != 5 {
		t.Fatal("block must win")
	}
}
func TestBodyAndCookieRedaction(t *testing.T) {
	p := Policy{Version: 2, level: 2}
	r, _ := p.finish(control.CallResult{OK: true, Result: json.RawMessage(`{"items":[{"name":"sid","domain":"test.org","value":"hidden"},{"name":"theme","domain":"test.org","value":"dark"}],"responseBody":{"body":"{\"access_token\":\"hidden\",\"count\":42}"},"requestHeaders":{"Authorization":"hidden","X-Trace":"ok"}}`)}, nil, false)
	s := string(r.Result)
	if !r.OK || strings.Contains(s, "hidden") || !strings.Contains(s, "dark") || !strings.Contains(s, "42") || !strings.Contains(s, "X-Trace") {
		t.Fatal(s)
	}
}

type privacyFixture struct {
	*fakeCaller
	destination string
	bodies      int
}

func (f *privacyFixture) Page(_ context.Context, q control.PageRequest) (control.CallResult, error) {
	if q.Action != "debug.request" {
		return control.CallResult{OK: true, Result: json.RawMessage(`{}`)}, nil
	}
	var arg struct{ HeadersOnly bool }
	if err := json.Unmarshal(q.Input, &arg); err != nil {
		return control.CallResult{}, err
	}
	if !arg.HeadersOnly {
		f.bodies++
	}
	b, err := json.Marshal(map[string]string{"url": "https://" + f.destination, "pageUrl": "https://app.test"})
	return control.CallResult{OK: true, Result: b}, err
}
func TestNetworkDestinationAndPageLevels(t *testing.T) {
	f := &privacyFixture{fakeCaller: &fakeCaller{result: control.CallResult{OK: true, Result: json.RawMessage(`{"tabs":[{"tabId":2,"url":"https://app.test"}]}`)}}}
	path := filepath.Join(t.TempDir(), "policy.json")
	g := Private(f, path)
	id := 2
	page := func(action string) bool {
		r, _ := g.Page(context.Background(), control.PageRequest{TabID: &id, Action: action, Input: json.RawMessage(`{"id":1,"body":true}`)})
		return r.OK
	}
	for level := 1; level <= 5; level++ {
		p := Policy{Version: 2, Sites: map[string]SiteRule{"app.test": {level, -1}, "blocked.test": {5, -1}, "limited.test": {3, -1}}}
		if err := SavePolicy(path, p); err != nil {
			t.Fatal(err)
		}
		if page("snapshot") != (level <= 4) || page("click") != (level <= 3) || page("screenshot") != (level <= 2) || page("eval") != (level <= 2) {
			t.Fatal(level)
		}
		f.bodies = 0
		f.destination = "blocked.test"
		if page("debug.request") || f.bodies != 0 {
			t.Fatal("blocked body", level)
		}
		f.destination = "limited.test"
		if page("debug.request") != (level <= 3) || f.bodies != 0 {
			t.Fatal("limited body", level)
		}
		f.destination = "app.test"
		if page("debug.request") != (level <= 3) || (f.bodies == 1) != (level <= 2) {
			t.Fatal("normal body", level)
		}
	}
}

func TestConfigurableDefaultsAndScriptAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"version":2}`)
	p, err := LoadPolicy(path)
	if err != nil || p.Level("a.test") != 2 || p.DefaultGrantMinutes != 30 || p.ScriptAccess != "inherit" {
		t.Fatal(p, err)
	}
	for _, s := range []string{
		`{"version":2,"defaultLevel":0}`, `{"version":2,"defaultLevel":6}`,
		`{"version":2,"defaultGrantMinutes":0}`, `{"version":2,"defaultGrantMinutes":90001}`,
		`{"version":2,"scriptAccess":"invalid"}`,
	} {
		write(s)
		if _, err := LoadPolicy(path); err == nil {
			t.Fatal("accepted", s)
		}
	}
	write(`{"version":2,"defaultLevel":5,"sites":{"app.test":{"level":2,"until":-1}}}`)
	f := &fakeCaller{result: control.CallResult{OK: true, Result: json.RawMessage(`{"tabs":[{"tabId":1,"url":"https://app.test/"},{"tabId":2,"url":"https://hidden.test/"}]}`)}}
	g := Private(f, path)
	call := func(a, in string) control.CallResult {
		r, _ := g.Call(context.Background(), a, control.Target{}, json.RawMessage(in), nil)
		return r
	}
	r := call("tabs.list", "{}")
	if !r.OK || !strings.Contains(string(r.Result), "app.test") || strings.Contains(string(r.Result), "hidden.test") {
		t.Fatal(r)
	}
	if call("scripts.list", "{}").OK {
		t.Fatal("default block allowed scripts")
	}
	write(`{"version":2,"defaultLevel":1,"scriptAccess":"read-only"}`)
	if !call("scripts.list", "{}").OK || call("scripts.edit.request", `{"uuid":"test"}`).OK || call("scripts.run", `{"uuid":"test"}`).OK {
		t.Fatal("script read-only bypass")
	}
	p, err = LoadPolicy(path)
	if err != nil || p.unrestricted() {
		t.Fatal("raw passthrough with script restriction")
	}
	write(`{"version":2,"defaultLevel":2,"scriptAccess":"blocked"}`)
	if call("scripts.list", "{}").OK || !call("tabs.list", "{}").OK {
		t.Fatal("script block affected page listing")
	}
}

func TestUnrestrictedBrowserToolsPreserveScopedRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	p := Policy{Version: 2, DefaultLevel: 1, UnrestrictedBrowserTools: true, ScriptAccess: "blocked", Sites: map[string]SiteRule{"blocked.test": {5, -1}, "limited.test": {2, -1}}}
	f := &fakeCaller{result: control.CallResult{OK: true, Result: json.RawMessage(`{"tabs":[{"tabId":1,"url":"https://ok.test/"},{"tabId":2,"url":"https://blocked.test/"},{"tabId":3,"url":"https://limited.test/"}]}`)}}
	g := Private(f, path)
	ctx := context.Background()
	save := func() {
		t.Helper()
		if err := SavePolicy(path, p); err != nil {
			t.Fatal(err)
		}
	}
	call := func(a, in string) bool {
		r, _ := g.Call(ctx, a, control.Target{}, json.RawMessage(in), nil)
		return r.OK
	}
	page := func(id int) bool {
		r, _ := g.Page(ctx, control.PageRequest{TabID: &id, Action: "cdp.send", Input: json.RawMessage(`{"method":"DOM.getDocument"}`)})
		return r.OK
	}
	endpoint := func() bool { r, _ := g.CDP(ctx, control.PathCDPEndpoint, control.CDPRequest{}); return r.OK }
	save()
	if !call("windows.list", "{}") || !call("history.search", "{}") || !endpoint() || !page(1) {
		t.Fatal("browser tools unavailable")
	}
	if page(2) || page(3) || call("tabs.open", `{"url":"https://blocked.test"}`) || call("cookies.list", `{"url":"https://blocked.test"}`) || call("scripts.list", "{}") || call("unknown.method", "{}") {
		t.Fatal("scoped or script bypass")
	}
	p.ReadOnly = true
	save()
	if endpoint() || call("history.search", "{}") || page(1) {
		t.Fatal("read-only override bypass")
	}
	p.ReadOnly = false
	p.DefaultLevel = 5
	save()
	if endpoint() || call("history.search", "{}") {
		t.Fatal("global block bypass")
	}
	p.DefaultLevel = 1
	p.UnrestrictedBrowserTools = false
	save()
	if endpoint() || call("history.search", "{}") || page(1) {
		t.Fatal("opt-in required")
	}
}

func TestQuietSessionRequiresExplicitFullAccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update func(*Policy)
	}{
		{"default level 2", func(p *Policy) { p.DefaultLevel = 2 }},
		{"override off", func(p *Policy) { p.UnrestrictedBrowserTools = false }},
		{"read only", func(p *Policy) { p.ReadOnly = true }},
		{"protected", func(p *Policy) { p.Protected = []string{"uuid"} }},
		{"script read only", func(p *Policy) { p.ScriptAccess = "read-only" }},
		{"script blocked", func(p *Policy) { p.ScriptAccess = "blocked" }},
		{"level 2 site", func(p *Policy) { p.Sites["private.test"] = SiteRule{2, -1} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{Version: 2, DefaultLevel: 1, UnrestrictedBrowserTools: true, Sites: map[string]SiteRule{}}
			tc.update(&p)
			path := filepath.Join(t.TempDir(), "policy.json")
			if err := SavePolicy(path, p); err != nil {
				t.Fatal(err)
			}
			if !guidedPrivacy(privacySession(Private(&fakeCaller{}, path))) {
				t.Fatal("restricted policy hid guidance")
			}
		})
	}
	if !guidedPrivacy(privacySession(Private(&fakeCaller{}, filepath.Join(t.TempDir(), "missing.json")))) {
		t.Fatal("missing policy hid guidance")
	}
}
