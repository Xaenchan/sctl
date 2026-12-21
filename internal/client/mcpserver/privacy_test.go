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
	if page(5, "eval") || !page(5, "debug.network") {
		t.Fatal("expiry")
	}
	p.ReadOnly = true
	save()
	if page(5, "click") || call("scripts.toggle.request", `{"uuid":"ok"}`).OK {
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
	p := Policy{Version: 1, Blocked: []string{"*.private.test"}, Patterns: []string{`invoice-[0-9]+`}, Protected: []string{"private-id"}}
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
