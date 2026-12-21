// privacy.go v1.0.0 — MCP 本机策略。每次调用重新读取，策略缺失时拒绝访问。
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/scriptscat/sctl/internal/client/control"
)

// Policy 仅由本机管理；临时授权只扩展页面操作，不解除黑名单或脱敏。
type Policy struct {
	Version   int      `json:"version"`
	ReadOnly  bool     `json:"readOnly"`
	Blocked   []string `json:"blocked"`
	Protected []string `json:"protected"`
	Patterns  []string `json:"patterns"`
	Scope     string   `json:"scope"`
	Until     int64    `json:"until"`
	rules     []*regexp.Regexp
}

// PolicyPath 与工作目录无关，隧道与菜单必须使用同一份程序。
func PolicyPath() (string, error) {
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	return filepath.Join(filepath.Dir(exe), "sctl-privacy.json"), nil
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validHost(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}
func (p *Policy) validate() error {
	if p.Version != 1 {
		return errors.New("expected policy version 1")
	}
	for _, s := range append([]string{p.Scope}, p.Blocked...) {
		if s == "" && p.Scope == "" {
			continue
		}
		if s != "*" && !validHost(strings.TrimPrefix(strings.ToLower(s), "*.")) {
			return errors.New("use a hostname, *.domain or *")
		}
	}
	for _, s := range append(append([]string{}, p.Blocked...), p.Protected...) {
		if strings.TrimSpace(s) == "" {
			return errors.New("empty rule")
		}
	}
	p.rules = nil
	for _, s := range p.Patterns {
		r, e := regexp.Compile(s)
		if e != nil || r.MatchString("") || len(s) > 1024 {
			return errors.New("invalid or empty-matching Go regex")
		}
		p.rules = append(p.rules, r)
	}
	return nil
}

// LoadPolicy 拒绝未知字段及尾随内容，避免拼写错误静默取消限制。
func LoadPolicy(path string) (Policy, error) {
	var p Policy
	b, e := os.ReadFile(path)
	if e != nil {
		return p, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if !json.Valid(b) || d.Decode(&p) != nil {
		return p, errors.New("invalid sctl-privacy.json")
	}
	e = p.validate()
	return p, e
}

// SavePolicy 校验后在同目录替换；失败时保留旧文件。
func SavePolicy(path string, p Policy) error {
	if e := p.validate(); e != nil {
		return e
	}
	b, e := json.MarshalIndent(p, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".privacy-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func hostname(raw string) string {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.Contains(raw, "\\") {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !validHost(h) || strings.ContainsAny(u.Host, "%") {
		return ""
	}
	return h
}
func matches(h, s string) bool {
	s = strings.ToLower(s)
	return s == "*" || s == h || (strings.HasPrefix(s, "*.") && strings.HasSuffix(h, s[1:]))
}
func (p Policy) allowed(h string) bool {
	if h == "" {
		return false
	}
	for _, s := range p.Blocked {
		if matches(h, s) {
			return false
		}
	}
	return true
}
func (p Policy) full(h string) bool {
	return !p.ReadOnly && p.allowed(h) && p.Until > time.Now().Unix() && matches(h, p.Scope)
}
func (p Policy) protected(id string) bool {
	for _, s := range p.Protected {
		if strings.EqualFold(strings.TrimSpace(id), s) {
			return true
		}
	}
	return false
}

type privateCaller struct {
	BridgeCaller
	path string
}

// Private 在 MCP 转发之前检查请求，在构造文本和结构化结果之前过滤回复。
func Private(c BridgeCaller, path string) BridgeCaller { return &privateCaller{c, path} }
func denied(msg string) (control.CallResult, error) {
	return control.CallResult{Error: &control.CallError{Code: "PRIVACY", Message: msg}}, nil
}

const noAccess = "Blocked by local sctl privacy policy"
const badConfig = "Check sctl-privacy.json beside sctl.exe"

func (g *privateCaller) CDP(context.Context, string, control.CDPRequest) (control.CallResult, error) {
	return denied(noAccess)
}
func (g *privateCaller) Browsers(ctx context.Context) ([]control.BrowserInfo, error) {
	p, e := LoadPolicy(g.path)
	if e != nil {
		return nil, errors.New(badConfig)
	}
	list, e := g.BridgeCaller.Browsers(ctx)
	if e != nil {
		return nil, errors.New("browser lookup failed")
	}
	for i := range list {
		list[i].Name = p.clean(list[i].Name)
	}
	return list, nil
}

func (g *privateCaller) Call(ctx context.Context, a string, t control.Target, in json.RawMessage, pending func()) (control.CallResult, error) {
	p, e := LoadPolicy(g.path)
	if e != nil {
		return denied(badConfig)
	}
	var x struct{ UUID, URL, Code string }
	if json.Unmarshal(in, &x) != nil || p.protected(x.UUID) {
		return denied(noAccess)
	}
	switch a {
	case "tabs.list", "scripts.list":
	case "scripts.metadata.get", "scripts.source.get", "scripts.source.grep", "scripts.logs":
		if x.UUID == "" {
			return denied(noAccess)
		}
	case "scripts.edit.request", "scripts.toggle.request", "scripts.delete.request":
		if p.ReadOnly || x.UUID == "" {
			return denied(noAccess)
		}
	case "scripts.install.request":
		if p.ReadOnly || x.Code == "" || x.URL != "" || len(p.Protected) > 0 {
			return denied(noAccess)
		}
	case "tabs.open":
		if p.ReadOnly || !p.allowed(hostname(x.URL)) {
			return denied(noAccess)
		}
	default:
		return denied(noAccess)
	}
	r, e := g.BridgeCaller.Call(ctx, a, t, in, pending)
	if e == nil && r.OK {
		// 用户审批可能耗时很久，期间本地策略可能改变。
		current, err := LoadPolicy(g.path)
		if err != nil || current.protected(x.UUID) {
			return denied(noAccess)
		}
		p = current
	}
	return p.finish(r, e, false)
}

// 不依赖焦点。多个实例合并时拒绝有歧义的标签页。
func (g *privateCaller) tab(ctx context.Context, q control.PageRequest) string {
	if q.TabID == nil {
		return ""
	}
	r, e := g.BridgeCaller.Call(ctx, "tabs.list", control.Target{Browser: q.Browser}, json.RawMessage("{}"), nil)
	var list struct {
		Tabs []struct {
			TabID   int
			URL     string
			Browser json.RawMessage
		}
	}
	if e != nil || !r.OK || json.Unmarshal(r.Result, &list) != nil {
		return ""
	}
	for _, t := range list.Tabs {
		if t.TabID == *q.TabID && len(t.Browser) == 0 {
			return hostname(t.URL)
		}
	}
	return ""
}

func (g *privateCaller) Page(ctx context.Context, q control.PageRequest) (control.CallResult, error) {
	p, e := LoadPolicy(g.path)
	if e != nil {
		return denied(badConfig)
	}
	h := g.tab(ctx, q)
	if !p.allowed(h) {
		return denied("Use an explicit tabId from tabs_list and select one browser. Blocked sites are unavailable.")
	}
	elevated := false
	switch q.Action {
	case "snapshot", "wait", "debug.status", "debug.console", "debug.network", "detach", "debug.stop":
		if p.ReadOnly && q.Activate {
			return denied(noAccess)
		}
	case "debug.request":
		var arg map[string]any
		if json.Unmarshal(q.Input, &arg) != nil || arg == nil {
			return denied(noAccess)
		}
		arg["body"] = false
		arg["headersOnly"] = true
		q.Input, e = json.Marshal(arg)
		if e != nil {
			return denied(noAccess)
		}
	case "debug.start", "debug.clear", "scroll", "click", "hover", "fill", "press", "select", "dialog":
		if p.ReadOnly {
			return denied(noAccess)
		}
	case "navigate":
		var a struct{ Action, URL string }
		if p.ReadOnly || json.Unmarshal(q.Input, &a) != nil || (a.Action != "reload" && (a.Action != "goto" || !p.allowed(hostname(a.URL)))) {
			return denied(noAccess)
		}
	case "eval", "screenshot":
		elevated = true
		if !p.full(h) {
			return denied("Requires a temporary site grant in Privacy.bat")
		}
	default:
		return denied(noAccess)
	}
	r, e := g.BridgeCaller.Page(ctx, q)
	if e == nil && r.OK && q.Action != "detach" && q.Action != "debug.stop" {
		after, err := LoadPolicy(g.path)
		if err != nil || !after.allowed(h) || (elevated && !after.full(h)) || g.tab(ctx, q) != h {
			return denied("Site or permission changed. Result withheld.")
		}
		p = after
	}
	return p.finish(r, e, q.Action == "screenshot")
}
