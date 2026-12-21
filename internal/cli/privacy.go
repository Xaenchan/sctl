// privacy.go v1.0.0 — 仅本机交互式菜单，不注册 MCP 工具。
package cli

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/scriptscat/sctl/internal/client/mcpserver"
)

func newPrivacyCmd() *cobra.Command {
	return &cobra.Command{Use: "privacy", Short: "Manage local MCP privacy rules", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		path, err := mcpserver.PolicyPath()
		if err != nil {
			return err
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
	fmt.Fprintln(out, "sctl Privacy 1.0.0   |   MCP only\n"+path)
	for !closed {
		p, err := mcpserver.LoadPolicy(path)
		if err != nil {
			return err
		}
		grant := "none"
		if p.Until > time.Now().Unix() && p.Scope != "" {
			grant = p.Scope + " until " + time.Unix(p.Until, 0).Format("2006-01-02 15:04:05 MST")
		}
		fmt.Fprintf(out, "\nRead-only: %t    Temporary access: %s\n", p.ReadOnly, grant)
		fmt.Fprintf(out, "[1] Blocked hosts (%d)   [2] Protected script UUIDs (%d)\n[3] Secret patterns (%d) [4] Toggle read-only and revoke grant\n[5] Grant site access   [6] Revoke grant\n[Enter] Exit\n", len(p.Blocked), len(p.Protected), len(p.Patterns))
		choice := ask("> ")
		switch choice {
		case "":
			return scan.Err()
		case "1", "2", "3":
			lists := map[string]*[]string{"1": &p.Blocked, "2": &p.Protected, "3": &p.Patterns}
			values := lists[choice]
			for i, v := range *values {
				fmt.Fprintf(out, "%d. %s\n", i+1, v)
			}
			help := map[string]string{"1": "Exact host or *.example.org (subdomains only). Use both to cover both.", "2": "Paste one script UUID from sctl get. Protection also disables new installs.", "3": "Go regex, e.g. invoice-[0-9]+. Avoid entering actual secrets."}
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
			p.Scope = ""
			p.Until = 0
		case "5":
			if p.ReadOnly {
				fmt.Fprintln(out, "Turn off read-only first.")
				continue
			}
			scope := ask("Host, *.example.org or * for all (Enter cancels): ")
			if scope == "" {
				continue
			}
			m := ask("Minutes [30], 1-120: ")
			if m == "" {
				m = "30"
			}
			n, e := strconv.Atoi(m)
			if e != nil || n < 1 || n > 120 {
				fmt.Fprintln(out, "Invalid duration.")
				continue
			}
			fmt.Fprintf(out, "Allow JavaScript and unmasked screenshots on %s for %d minutes. Page data may be exposed. Blocked sites stay denied.\n", scope, n)
			if ask("Type YES to replace the current grant: ") != "YES" {
				continue
			}
			p.Scope = scope
			p.Until = time.Now().Add(time.Duration(n) * time.Minute).Unix()
		case "6":
			p.Scope = ""
			p.Until = 0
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
