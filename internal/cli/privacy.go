// privacy.go v1.2.0 — 仅本机交互式菜单，不注册 MCP 工具。
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/scriptscat/sctl/internal/client/mcpserver"
)

func newPrivacyCmd() *cobra.Command {
	return &cobra.Command{Use: "privacy [list|set|remove|check|grant|revoke] [host=level:minutes ...]", Short: "Manage local MCP privacy rules", RunE: func(cmd *cobra.Command, args []string) error {
		path, err := mcpserver.PolicyPath()
		if err != nil {
			return err
		}
		if len(args) > 0 {
			policy, err := mcpserver.LoadPolicy(path)
			if err != nil {
				return err
			}
			if args[0] == "list" {
				showGrants(cmd.OutOrStdout(), policy)
				return nil
			}
			if args[0] == "check" && len(args) == 2 {
				fmt.Fprintln(cmd.OutOrStdout(), "Effective level:", policy.Level(strings.ToLower(args[1])))
				return nil
			}
			if err = changeGrants(&policy, args[0], args[1:]); err != nil {
				return err
			}
			if err = mcpserver.SavePolicy(path, policy); err != nil {
				return err
			}
			showGrants(cmd.OutOrStdout(), policy)
			return nil
		}
		return privacyMenu(path, cmd.InOrStdin(), cmd.OutOrStdout())
	}}
}

func privacyMenu(path string, in io.Reader, out io.Writer) error {
	scan := bufio.NewScanner(in)
	closed := false
	ask := func(prompt string) string {
		fmt.Fprint(out, prompt)
		if !scan.Scan() {
			closed = true
			return ""
		}
		return strings.TrimSpace(scan.Text())
	}
	fmt.Fprintln(out, "sctl Privacy 1.2.0   |   MCP only\n"+path)
	for !closed {
		p, err := mcpserver.LoadPolicy(path)
		if err != nil {
			return err
		}
		showGrants(out, p)
		fmt.Fprintln(out, "1 Full | 2 Standard | 3 Limited | 4 Inspect | 5 Block")
		fmt.Fprintln(out, "[1] Set sites  [2] Protected scripts  [3] Secret patterns")
		fmt.Fprintln(out, "[4] Toggle read-only  [5] Check host  [6] Remove rules  [Enter] Exit")
		choice := ask("> ")
		switch choice {
		case "":
			return scan.Err()
		case "2", "3":
			lists := map[string]*[]string{"2": &p.Protected, "3": &p.Patterns}
			values := lists[choice]
			for i, v := range *values {
				fmt.Fprintf(out, "%d. %s\n", i+1, v)
			}
			help := map[string]string{"2": "Paste one script UUID from sctl get. Protection also disables new installs.", "3": "Go regex, e.g. invoice-[0-9]+. Avoid entering actual secrets."}
			fmt.Fprintln(out, help[choice])
			value := ask("Add a rule, -number to remove, Enter to cancel: ")
			if value == "" {
				continue
			}
			if strings.HasPrefix(value, "-") {
				i, e := strconv.Atoi(value[1:])
				if e != nil || i < 1 || i > len(*values) {
					fmt.Fprintln(out, "Invalid number.")
					continue
				}
				*values = append((*values)[:i-1], (*values)[i:]...)
			} else {
				*values = append(*values, value)
			}
		case "4":
			p.ReadOnly = !p.ReadOnly
		case "5":
			h := ask("Hostname: ")
			fmt.Fprintln(out, "Effective level:", p.Level(strings.ToLower(h)))
			continue
		case "1", "6":
			action, prompt := "set", "host=level:minutes ... (example.org=1:30 *.example.net=5:-1): "
			if choice == "6" {
				action = "remove"
				prompt = "Exact rules to remove: "
			}
			line := ask(prompt)
			if line == "" {
				continue
			}
			if err := changeGrants(&p, action, strings.Fields(line)); err != nil {
				fmt.Fprintln(out, err)
				continue
			}
		default:
			continue
		}
		if e := mcpserver.SavePolicy(path, p); e != nil {
			fmt.Fprintln(out, "Not saved:", e)
		} else {
			fmt.Fprintln(out, "Saved. Applies to the next MCP call.")
		}
	}
	return scan.Err()
}

// changeGrants 只修改内存副本，整行校验通过后由调用方一次保存。
func changeGrants(p *mcpserver.Policy, action string, entries []string) error {
	if len(entries) == 0 {
		return errors.New("use set host=level:minutes, remove host or list")
	}
	now := time.Now().Unix()
	for _, entry := range entries {
		host, spec, has := strings.Cut(entry, "=")
		if strings.Contains(entry, "://") {
			u, err := url.Parse(entry)
			if err != nil || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
				return errors.New("invalid web URL")
			}
			host = u.Hostname()
			spec = ""
			has = false
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if action == "remove" || action == "revoke" {
			if has {
				return errors.New("remove by hostname")
			}
			if action == "revoke" && host == "/all" {
				for h, r := range p.Sites {
					if r.Level == 1 {
						delete(p.Sites, h)
					}
				}
				continue
			}
			if action == "revoke" && p.Sites[host].Level != 1 {
				return errors.New("use remove for non-level-1 rules")
			}
			delete(p.Sites, host)
			continue
		}
		if action == "grant" {
			if !has {
				spec = "30"
			}
			spec = "1:" + spec
		} else if action != "set" {
			return errors.New("use set, remove, grant, revoke, check or list")
		}
		level, duration, timed := strings.Cut(spec, ":")
		n, err := strconv.Atoi(level)
		if err != nil || n < 1 || n > 5 {
			return errors.New("use host=level:minutes (levels 1-5)")
		}
		if !timed {
			duration = "-1"
			if n == 1 {
				duration = "30"
			}
		}
		minutes, err := strconv.Atoi(duration)
		if err != nil || (minutes != -1 && (minutes < 1 || minutes > 90000)) {
			return errors.New("use 1-90000 minutes or -1")
		}
		expiry := mcpserver.Expiry(-1)
		if minutes != -1 {
			expiry = mcpserver.Expiry(now + int64(minutes)*60)
		}
		p.Sites[host] = mcpserver.SiteRule{Level: n, Until: expiry}
	}
	return nil
}
func showGrants(out io.Writer, p mcpserver.Policy) {
	fmt.Fprintf(out, "Global level %d | Read-only %t\n", p.Level("*"), p.ReadOnly)
	hosts := []string{}
	for h := range p.Sites {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		r := p.Sites[h]
		until := "no expiry"
		if r.Until != -1 {
			until = time.Unix(int64(r.Until), 0).Format("2006-01-02 15:04 MST")
		}
		if !r.Active() {
			until = "expired"
		}
		fmt.Fprintf(out, "%-32s %d   %s\n", h, r.Level, until)
	}
}
