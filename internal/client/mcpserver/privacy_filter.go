// privacy_filter.go v1.2.0 — 只处理 MCP 返回值，不改写浏览器或用户脚本。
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
	if p.level == 1 {
		return s
	}
	s = links.ReplaceAllStringFunc(s, func(raw string) string {
		if !p.allowed(hostname(raw)) {
			return "[hidden URL]"
		}
		if p.level == 2 {
			return privateParam.ReplaceAllString(raw, "$1[redacted]")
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
func (p Policy) filterBody(doc any) (any, bool) { p.insideBody = true; return p.filter(doc, false) }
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
		// 在遍历字段之前确定整条记录的级别，避免依赖 Go map 的迭代顺序。
		for _, k := range []string{"url", "frameUrl", "pageUrl", "partitionTopLevelSite"} {
			if raw, ok := x[k].(string); ok && raw != "" {
				n := p.Level(hostname(raw))
				if n == 5 || (n >= 4 && (x["pageUrl"] != nil || x["domain"] != nil)) {
					return nil, false
				}
				if p.level != 0 {
					p.level = max(p.level, n)
				}
			}
		}
		if d, ok := x["domain"].(string); ok && x["value"] != nil {
			n := p.Level(strings.TrimPrefix(strings.ToLower(d), "."))
			if n > 2 {
				return nil, false
			}
			p.level = max(p.level, n)
		}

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
			case "value":
				if name, ok := x["name"].(string); ok && p.level != 1 && (secretField.MatchString(name) || sensitiveCookie.MatchString(name) || (x["domain"] != nil && x["httpOnly"] == true)) {
					out[k] = mask
					continue
				}
			case "requestbody", "responsebody":
				if p.level == 1 || p.level == 2 {
					if fields, ok := item.(map[string]any); ok && fields["base64Encoded"] == true && p.level == 2 {
						out[k] = mask
						continue
					}
					if value, ok := p.filter(item, false); ok {
						out[k] = value
					}
				}
				continue
			case "body":
				if !p.insideBody && p.level == 2 && len(s) > 0 && (strings.HasPrefix(strings.TrimSpace(s), "{") || strings.HasPrefix(strings.TrimSpace(s), "[")) {
					var doc any
					dec := json.NewDecoder(strings.NewReader(s))
					dec.UseNumber()
					if json.Valid([]byte(s)) && dec.Decode(&doc) == nil {
						clean, _ := p.filterBody(doc)
						b, err := json.Marshal(clean)
						if err == nil {
							out[k] = string(b)
						}
						continue
					}
				}
			case "postdata", "remoteaddress", "cookies", "headers":
				if p.level == 1 {
					out[k] = item
				}

				continue
			case "requestheaders", "responseheaders":
				safe := map[string]any{}
				fields, _ := item.(map[string]any)
				for name, value := range fields {
					if p.level == 1 {
						safe[name] = value
						continue
					}
					if p.level == 2 {
						if !secretField.MatchString(name) && !sensitiveCookie.MatchString(name) {
							if val, ok := value.(string); ok {
								safe[name] = p.clean(val)
							}
						}
						continue
					}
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
			if p.level != 1 && (secretField.MatchString(k) || (p.insideBody && sensitiveCookie.MatchString(k))) {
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

var sensitiveCookie = regexp.MustCompile(`(?i)(?:auth|session|signature|credential|(?:^|[-_])(?:sid|sess|jwt|sig|key|csrf)(?:$|[-_])|^__secure-|^__host-)`)
var privateParam = regexp.MustCompile(`(?i)([?&#](?:[a-z0-9_-]*(?:token|signature|secret|password|credential|api[_-]?key)|code|key|sig|auth|sid|session)=)[^&#\s]*`)
