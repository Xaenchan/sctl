// privacy_filter.go v1.0.0 — 只处理 MCP 返回值，不改写浏览器或用户脚本。
package mcpserver

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/scriptscat/sctl/internal/client/control"
)

var (
	links       = regexp.MustCompile(`(?i)https?://[^\s"'<>` + "\x60" + `]+`)
	credentials = regexp.MustCompile(`(?i)\b(?:bearer\s+|basic\s+)[a-z0-9._~+/=-]+|\b(?:sk-(?:proj-)?|github_pat_|gh[pousr]_|xox[baprs]-)[a-z0-9_-]{10,}|\beyJ[\w-]+\.[\w-]+\.[\w-]+`)
	assignment  = regexp.MustCompile(`(?i)\b(?:[\w-]*(?:token|secret|password|passwd|api[_-]?key|sessionid|csrf|xsrf|authorization)|pwd|session)["']?\s*[:=]\s*(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}]+)`)
	cookieLine  = regexp.MustCompile(`(?i)\b(?:set-cookie|cookie|authorization|proxy-authorization)\s*:[^\r\n]*`)
	secretField = regexp.MustCompile(`(?i)(?:token|secret|password|passwd|api[_-]?key|session[_-]?id|csrf|xsrf|authorization|cookie|^pwd$|^session$)`)
)

const mask = "[redacted]"

func (p Policy) clean(s string) string {
	s = links.ReplaceAllStringFunc(s, func(raw string) string {
		if !p.allowed(hostname(raw)) {
			return "[hidden URL]"
		}
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			return raw[:i]
		}
		return raw
	})
	for _, r := range []*regexp.Regexp{cookieLine, credentials, assignment} {
		s = r.ReplaceAllString(s, mask)
	}
	for _, r := range p.rules {
		s = r.ReplaceAllString(s, mask)
	}
	return s
}
func (p Policy) filter(v any, image bool) (any, bool) {
	switch x := v.(type) {
	case []any:
		out := make([]any, 0, len(x))
		for _, item := range x {
			if value, ok := p.filter(item, false); ok {
				out = append(out, value)
			}
		}
		return out, true
	case map[string]any:
		if _, tab := x["tabId"]; tab {
			if _, title := x["title"]; title {
				raw, _ := x["url"].(string)
				if !p.allowed(hostname(raw)) {
					return nil, false
				}
			}
		}
		out := make(map[string]any, len(x))
		for k, item := range x {
			s, _ := item.(string)
			key := strings.ToLower(k)
			switch key {
			case "uuid":
				if p.protected(s) {
					return nil, false
				}
			case "url", "pageurl", "frameurl":
				if key == "pageurl" && s == "" {
					return nil, false
				}
				if s != "" && !p.allowed(hostname(s)) {
					return nil, false
				}
			case "requestbody", "responsebody", "postdata", "remoteaddress", "cookies", "headers":
				continue
			case "requestheaders", "responseheaders":
				safe := map[string]any{}
				fields, _ := item.(map[string]any)
				for name, value := range fields {
					switch strings.ToLower(name) {
					case "content-type", "content-length", "content-encoding", "cache-control", "accept", "accept-encoding", "vary":
						if val, ok := value.(string); ok {
							safe[name] = p.clean(val)
						}
					}
				}
				out[k] = safe
				continue
			case "data":
				if image {
					out[k] = item
					continue
				}
			}
			if secretField.MatchString(k) {
				continue
			}
			if value, ok := p.filter(item, false); ok {
				out[p.clean(k)] = value
			}
		}
		return out, true
	case string:
		return p.clean(x), true
	default:
		return v, true
	}
}
func (p Policy) finish(r control.CallResult, e error, image bool) (control.CallResult, error) {
	if e != nil || !r.OK {
		code := "CALL_FAILED"
		if r.Error != nil && safeCode.MatchString(r.Error.Code) {
			code = r.Error.Code
		}
		return control.CallResult{Error: &control.CallError{Code: code, Message: "Local call failed. Details withheld by privacy filter."}}, nil
	}
	if len(r.Result) == 0 {
		r.Result = json.RawMessage("{}")
	}
	var data any
	d := json.NewDecoder(bytes.NewReader(r.Result))
	d.UseNumber()
	if !json.Valid(r.Result) || d.Decode(&data) != nil {
		return denied(noAccess)
	}
	filtered, ok := p.filter(data, image)
	if !ok {
		return denied(noAccess)
	}
	b, e := json.Marshal(filtered)
	if e != nil {
		return denied(noAccess)
	}
	return control.CallResult{OK: true, Result: b}, nil
}

var safeCode = regexp.MustCompile(`^[A-Z_]{1,48}$`)
