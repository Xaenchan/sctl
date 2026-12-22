// privacy.go v1.5.0 — MCP 本机策略。每次调用重新读取，策略缺失时拒绝访问。
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/scriptscat/sctl/internal/client/control"
	"github.com/scriptscat/sctl/internal/pkg/protocol"
)

// Policy 仅由本机管理；站点规则覆盖默认级别，但不能解除匹配的禁止规则。
type Policy struct {
	UnrestrictedBrowserTools bool                `json:"unrestrictedBrowserTools"`
	DefaultLevel             int                 `json:"defaultLevel"`
	DefaultGrantMinutes      int                 `json:"defaultGrantMinutes"`
	ScriptAccess             string              `json:"scriptAccess"`
	Sites                    map[string]SiteRule `json:"sites"`
	level                    int
	insideBody               bool
	Version                  int               `json:"version"`
	ReadOnly                 bool              `json:"readOnly"`
	Blocked                  []string          `json:"blocked,omitempty"`
	Protected                []string          `json:"protected"`
	Patterns                 []string          `json:"patterns"`
	Grants                   map[string]Expiry `json:"grants,omitempty"`
	RequireEvalGrant         bool              `json:"requireEvalGrant,omitempty"`
	Scope                    string            `json:"scope,omitempty"`
	Until                    int64             `json:"until,omitempty"`
	rules                    []*regexp.Regexp
}

// Expiry 使用绝对时间，避免每次重读文件时重置倒计时。-1 表示永久。
type Expiry int64

func (x Expiry) MarshalJSON() ([]byte, error) {
	if x == -1 {
		return []byte("-1"), nil
	}
	return json.Marshal(time.Unix(int64(x), 0).UTC().Format(time.RFC3339))
}
func (x *Expiry) UnmarshalJSON(b []byte) error {
	if string(b) == "-1" {
		*x = -1
		return nil
	}
	var stamp time.Time
	if err := json.Unmarshal(b, &stamp); err != nil || stamp.Unix() <= 0 {
		return errors.New("expected RFC3339 expiry or -1")
	}
	*x = Expiry(stamp.Unix())
	return nil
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
	if p.DefaultLevel < 1 || p.DefaultLevel > 5 {
		return errors.New("defaultLevel must be 1-5")
	}
	if p.DefaultGrantMinutes != -1 && (p.DefaultGrantMinutes < 1 || p.DefaultGrantMinutes > 90000) {
		return errors.New("defaultGrantMinutes must be 1-90000 or -1")
	}
	switch p.ScriptAccess {
	case "inherit", "read-only", "blocked":
	default:
		return errors.New("scriptAccess must be inherit, read-only or blocked")
	}
	if p.Version != 1 && p.Version != 2 {
		return errors.New("expected policy version 1 or 2")
	}
	if p.Sites == nil {
		p.Sites = map[string]SiteRule{}
	}
	if p.Version == 1 {
		if len(p.Sites) > 0 {
			return errors.New("sites require version 2")
		}
		if p.RequireEvalGrant {
			p.Sites["*"] = SiteRule{3, -1}
		}
		for h, x := range p.Grants {
			p.Sites[strings.ToLower(h)] = SiteRule{2, x}
		}
		if p.Scope != "" && p.Until > 0 {
			p.Sites[strings.ToLower(p.Scope)] = SiteRule{2, Expiry(p.Until)}
		}
		for _, h := range p.Blocked {
			p.Sites[strings.ToLower(h)] = SiteRule{5, -1}
		}
		p.Version = 2
		p.Blocked = nil
		p.Grants = nil
		p.RequireEvalGrant = false
		p.Scope = ""
		p.Until = 0
	} else if len(p.Blocked) > 0 || len(p.Grants) > 0 || p.Scope != "" || p.Until != 0 || p.RequireEvalGrant {
		return errors.New("do not mix legacy settings with version 2")
	}
	for h, r := range p.Sites {
		if h != strings.ToLower(h) || (h != "*" && !validHost(strings.TrimPrefix(h, "*."))) || r.Level < 1 || r.Level > 5 || (r.Until != -1 && r.Until <= 0) {
			return errors.New("use lowercase hosts, level 1-5 and an RFC3339 expiry or -1")
		}
	}
	for _, id := range p.Protected {
		if strings.TrimSpace(id) == "" {
			return errors.New("empty UUID")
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
	p := Policy{DefaultLevel: 2, DefaultGrantMinutes: 30, ScriptAccess: "inherit"}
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
	if p.DefaultLevel == 0 {
		p.DefaultLevel = 2
	}
	if p.DefaultGrantMinutes == 0 {
		p.DefaultGrantMinutes = 30
	}
	if p.ScriptAccess == "" {
		p.ScriptAccess = "inherit"
	}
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

// SiteRule 把站点级别与绝对到期时间保存在同一条规则中。
type SiteRule struct {
	Level int    `json:"level"`
	Until Expiry `json:"until"`
}

func (r SiteRule) Active() bool { return r.Until == -1 || int64(r.Until) > time.Now().Unix() }

// Level 禁止规则优先，其余按精确主机、最长通配符、全局默认值选择。
func (p Policy) Level(h string) int {
	if h == "" {
		return 5
	}
	n, best := p.DefaultLevel, -1
	if n == 0 {
		n = 2
	}
	for site, r := range p.Sites {
		if !r.Active() || !matches(h, site) {
			continue
		}
		if r.Level == 5 {
			return 5
		}
		score := len(site)
		if site == h {
			score += 300
		}
		if score > best {
			n, best = r.Level, score
		}
	}
	if p.ReadOnly && n < 4 {
		return 4
	}
	return n
}
func (p Policy) allowed(h string) bool { return p.Level(h) < 5 }

// 不能限定站点的工具仅在全局开放且没有例外时直通。
func (p Policy) unrestricted() bool {
	if p.Level("*") != 1 || len(p.Protected) > 0 || (p.ScriptAccess != "" && p.ScriptAccess != "inherit") {
		return false
	}
	for _, r := range p.Sites {
		if r.Active() && r.Level != 1 {
			return false
		}
	}
	return true
}

// 浏览器全局工具不能可靠限定来源；本机所有者可选择仅靠客户端遵守站点规则。
// 全局只读和全局禁止仍然优先。
func (p Policy) browserOverride() bool {
	return p.UnrestrictedBrowserTools && !p.ReadOnly && p.Level("*") < 5
}

// 只放行已公开的浏览器方法；脚本方法和已有站点检查不受影响。
func (p Policy) advisoryBrowserCall(action, rawURL string) bool {
	if !p.browserOverride() {
		return false
	}
	switch action {
	case "tabs.list", "tabs.open", "cookies.get", "cookies.set", "cookies.remove":
		return false
	case "cookies.list":
		if rawURL != "" {
			return false
		}
	}
	proto, err := protocol.Load()
	if err != nil {
		return false
	}
	a, ok := proto.Actions[action]
	return ok && a.Peer == protocol.PeerBrowser && !a.Internal
}

// 默认禁止与显式全局禁止不同：前者允许站点例外，后者不能覆盖。
func (p Policy) canDiscover() bool {
	if p.Level("*") < 5 {
		return true
	}
	if r := p.Sites["*"]; r.Active() && r.Level == 5 {
		return false
	}
	for _, r := range p.Sites {
		if r.Active() && r.Level < 5 {
			return true
		}
	}
	return false
}

// 脚本没有单一站点；独立限制只收紧全局级别。
func (p Policy) scriptLevel() int {
	n := p.Level("*")
	switch p.ScriptAccess {
	case "read-only":
		return max(n, 4)
	case "blocked":
		return 5
	default:
		return n
	}
}

// 列表保留允许的站点，但不能以默认禁止级别遮盖允许站点的数据。
func (p Policy) callLevel(action, host string) int {
	switch {
	case strings.HasPrefix(action, "scripts."):
		return p.scriptLevel()
	case strings.HasPrefix(action, "cookies.") || action == "tabs.open":
		return p.Level(host)
	case action == "tabs.list" && p.canDiscover() && p.Level("*") == 5:
		return 2
	default:
		return p.Level("*")
	}
}

func (p Policy) hint(h string, n int) (control.CallResult, error) {
	return p.requireLevel(h, n, 2)
}

func (p Policy) requireLevel(h string, n, required int) (control.CallResult, error) {
	if !validHost(h) {
		return denied("Blocked. Ask the owner to review local privacy rules.")
	}
	if n == 5 {
		return denied(fmt.Sprintf("Site %s is blocked. Ask the owner to review the matching block or default level before granting access.", h))
	}
	if p.ReadOnly && required < 4 {
		return denied("Global read-only is enabled. Ask the owner to review it; a site grant cannot override it.")
	}
	return denied(fmt.Sprintf("Level %d. Ask the owner to run locally: sctl privacy set %s=%d:%d", n, h, required, p.DefaultGrantMinutes))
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
	// Metadata is fixed for the lifetime of a server; requests still load the live policy.
	quiet bool
}

// Private 在 MCP 转发之前检查请求，在构造文本和结构化结果之前过滤回复。
func Private(c BridgeCaller, path string) BridgeCaller {
	return &privateCaller{BridgeCaller: c, path: path}
}
func denied(msg string) (control.CallResult, error) {
	return control.CallResult{Error: &control.CallError{Code: "PRIVACY", Message: msg}}, nil
}

const noAccess = "Blocked by local sctl privacy policy. Ask the owner to review permissions; reconnect MCP if the policy changed."
const badConfig = "Check sctl-privacy.json beside sctl.exe"

func (g *privateCaller) CDP(ctx context.Context, path string, q control.CDPRequest) (control.CallResult, error) {
	p, err := LoadPolicy(g.path)
	if err == nil && (p.unrestricted() || (!g.quiet && p.browserOverride())) {
		return g.BridgeCaller.CDP(ctx, path, q)
	}
	return denied(noAccess)
}
func (g *privateCaller) Browsers(ctx context.Context) ([]control.BrowserInfo, error) {
	p, e := LoadPolicy(g.path)
	if e != nil {
		return nil, errors.New(badConfig)
	}
	if !p.canDiscover() {
		return nil, errors.New(noAccess)
	}
	if p.unrestricted() {
		return g.BridgeCaller.Browsers(ctx)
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
	if p.unrestricted() {
		return g.BridgeCaller.Call(ctx, a, t, in, pending)
	}
	var x struct{ UUID, URL, Code string }
	if json.Unmarshal(in, &x) != nil || p.protected(x.UUID) {
		return denied(noAccess)
	}
	host := hostname(x.URL)
	if !g.quiet && p.advisoryBrowserCall(a, x.URL) {
		// 明确 URL 的新操作仍按目标站点限制；无法限定的操作由客户端遵守策略。
		if x.URL != "" && p.Level(host) != 1 {
			return p.requireLevel(host, p.Level(host), 1)
		}
		return g.BridgeCaller.Call(ctx, a, t, in, pending)
	}
	p.level = p.callLevel(a, host)
	if p.level == 5 {
		return denied(noAccess)
	}
	switch a {
	case "cookies.list", "cookies.get", "cookies.set", "cookies.remove":
		if host == "" {
			return denied("Provide a specific HTTP(S) url for cookies.")
		}
		p.level = p.Level(host)
		if p.level > 2 {
			required := 2
			if a == "cookies.set" || a == "cookies.remove" {
				required = 1
			}
			return p.requireLevel(host, p.level, required)
		}
		if p.level != 1 && (a == "cookies.set" || a == "cookies.remove") {
			return p.requireLevel(host, p.level, 1)
		}
	case "tabs.list", "scripts.list":
	case "scripts.metadata.get", "scripts.source.get", "scripts.source.grep", "scripts.logs":
		if x.UUID == "" {
			return denied(noAccess)
		}
	case "scripts.edit.request", "scripts.toggle.request", "scripts.delete.request":
		if p.level >= 4 || x.UUID == "" {
			return denied(noAccess)
		}
	case "scripts.install.request":
		if p.level >= 4 || x.Code == "" || x.URL != "" || len(p.Protected) > 0 {
			return denied(noAccess)
		}
	case "tabs.open":
		if p.Level(host) >= 4 {
			return p.requireLevel(host, p.Level(host), 3)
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
		current.level = current.callLevel(a, host)
		if current.level > p.level {
			return denied(noAccess)
		}
		current.level = p.level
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
	if p.unrestricted() {
		return g.BridgeCaller.Page(ctx, q)
	}
	h := g.tab(ctx, q)
	if h == "" {
		return denied("Use an explicit tabId from tabs_list and select one browser.")
	}
	n := p.Level(h)
	if n == 5 {
		return p.hint(h, n)
	}
	if n >= 4 && q.Activate {
		return p.requireLevel(h, n, 3)
	}
	switch q.Action {
	case "snapshot", "wait", "detach", "debug.stop":
	case "debug.status", "debug.console", "debug.network", "debug.request":
		if n >= 4 {
			return p.requireLevel(h, n, 3)
		}
	case "eval", "screenshot":
		if n > 2 {
			return p.hint(h, n)
		}
	case "debug.start", "debug.clear", "scroll", "type", "click", "hover", "fill", "press", "select", "dialog":
		if n >= 4 {
			return p.requireLevel(h, n, 3)
		}
	case "navigate":
		var a struct{ Action, URL string }
		if n >= 4 || json.Unmarshal(q.Input, &a) != nil || (a.Action != "reload" && (a.Action != "goto" || p.Level(hostname(a.URL)) >= 4)) {
			return denied(noAccess)
		}
	case "upload":
		if n != 1 {
			return p.requireLevel(h, n, 1)
		}
	case "cdp.send":
		if g.quiet || !p.browserOverride() {
			return denied("Raw CDP requires unrestricted browser tools. Ask the owner to review local privacy settings and reconnect MCP if they changed.")
		}
		if n != 1 {
			return p.requireLevel(h, n, 1)
		}
	default:
		return denied(noAccess)
	}
	// 先按记录中的实际目的地和来源检查权限，避免跨域请求继承标签页的宽松规则。
	var r control.CallResult
	if q.Action == "debug.request" {
		var a struct {
			ID   int64 `json:"id"`
			Body bool  `json:"body"`
		}
		if json.Unmarshal(q.Input, &a) != nil || a.ID <= 0 {
			return denied(noAccess)
		}
		probe := q
		probe.Input = json.RawMessage(fmt.Sprintf(`{"id":%d,"headersOnly":true}`, a.ID))
		meta, err := g.BridgeCaller.Page(ctx, probe)
		if err != nil || !meta.OK {
			return p.finish(meta, err, false)
		}
		var m struct{ URL, PageURL, FrameURL string }
		if json.Unmarshal(meta.Result, &m) != nil || m.URL == "" {
			return denied(noAccess)
		}
		for _, u := range []string{m.URL, m.PageURL, m.FrameURL} {
			if u != "" {
				n = max(n, p.Level(hostname(u)))
			}
		}
		if n >= 4 {
			return denied(noAccess)
		}
		if n == 3 {
			r = meta
		}
	}
	if !r.OK {
		r, e = g.BridgeCaller.Page(ctx, q)
	}
	if e == nil && r.OK && q.Action != "detach" && q.Action != "debug.stop" {
		after, err := LoadPolicy(g.path)
		if err != nil || after.Level(h) > n || g.tab(ctx, q) != h {
			return denied("Site or permission changed. Result withheld.")
		}
		p = after
	}
	p.level = n
	return p.finish(r, e, q.Action == "screenshot")
}
