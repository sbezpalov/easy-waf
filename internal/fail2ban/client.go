// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package fail2ban

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/easy-waf/easy-waf/internal/host/hostspec"
	"github.com/easy-waf/easy-waf/internal/host/runner"
)

// CommandRunner runs fail2ban-client subcommands (bin is ignored when using the broker runner).
type CommandRunner func(ctx context.Context, bin string, args ...string) ([]byte, error)

// Client wraps fail2ban-client for status and unban operations.
type Client struct {
	Bin string
	Run CommandRunner
}

// Status is a lightweight integration snapshot for the UI.
type Status struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Message   string `json:"message,omitempty"`
}

// JailSummary lists banned IPs for one jail.
type JailSummary struct {
	Name        string   `json:"name"`
	BannedIPs   []string `json:"banned_ips"`
	Unavailable bool     `json:"unavailable,omitempty"`
}

// Overview is returned by GET /integrations/fail2ban.
type Overview struct {
	Status Status        `json:"status"`
	Jails  []JailSummary `json:"jails"`
}

func brokerRunner(ctx context.Context, _ string, args ...string) ([]byte, error) {
	argv := append([]string{"fail2ban"}, args...)
	return runner.Privileged(ctx, argv...)
}

// DefaultClient returns a client that invokes fail2ban-client via easy-waf-hostd.
// EASY_WAF_FAIL2BAN_USE_SUDO is deprecated and ignored.
func DefaultClient() *Client {
	return &Client{
		Bin: resolveBin(),
		Run: brokerRunner,
	}
}

func resolveBin() string {
	for _, p := range []string{"/usr/bin/fail2ban-client", "/bin/fail2ban-client", "fail2ban-client"} {
		if p == "fail2ban-client" {
			if lp, err := exec.LookPath(p); err == nil {
				return lp
			}
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/usr/bin/fail2ban-client"
}

func isNotInstalledErr(err error, msg string) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	low := strings.ToLower(msg)
	return strings.Contains(low, "fail2ban-client not found") ||
		strings.Contains(low, "fail2ban-client: not found") ||
		strings.Contains(low, "executable file not found")
}

// Ping checks whether the fail2ban daemon responds.
func (c *Client) Ping(ctx context.Context) Status {
	out, err := c.run(ctx, "ping")
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if isNotInstalledErr(err, msg) {
			return Status{Message: ErrNotInstalled.Error()}
		}
		return Status{Installed: true, Running: false, Message: msg}
	}
	if strings.Contains(strings.ToLower(string(out)), "pong") {
		return Status{Installed: true, Running: true, Message: "pong"}
	}
	return Status{Installed: true, Running: false, Message: strings.TrimSpace(string(out))}
}

// Overview collects global status and per-jail banned IP lists.
func (c *Client) Overview(ctx context.Context) (Overview, error) {
	st := c.Ping(ctx)
	if !st.Installed && st.Message == ErrNotInstalled.Error() {
		return Overview{Status: st, Jails: []JailSummary{}}, ErrNotInstalled
	}
	if !st.Running {
		return Overview{Status: st, Jails: []JailSummary{}}, nil
	}
	out, err := c.run(ctx, "status")
	if err != nil {
		st.Message = strings.TrimSpace(string(out))
		return Overview{Status: st, Jails: []JailSummary{}}, err
	}
	names := parseStatusJails(string(out))
	if names == nil {
		return Overview{Status: st}, fmt.Errorf("fail2ban status: missing jail list")
	}
	jails := make([]JailSummary, 0, len(names))
	for _, name := range names {
		js, err := c.JailStatus(ctx, name)
		if err != nil {
			js = JailSummary{Name: name, Unavailable: true}
		}
		jails = append(jails, js)
	}
	return Overview{Status: st, Jails: jails}, nil
}

// JailStatus returns banned IPs for one jail.
func (c *Client) JailStatus(ctx context.Context, jail string) (JailSummary, error) {
	jail = strings.TrimSpace(jail)
	if !hostspec.ValidJailName(jail) {
		return JailSummary{}, ErrInvalidJail
	}
	out, err := c.run(ctx, "status", jail)
	if err != nil {
		return JailSummary{Name: jail, BannedIPs: []string{}}, fmt.Errorf("fail2ban status %s: %w: %s", jail, err, strings.TrimSpace(string(out)))
	}
	ips := parseJailBannedIPs(string(out))
	if ips == nil {
		return JailSummary{Name: jail}, fmt.Errorf("fail2ban status %s: missing banned IP list", jail)
	}
	return JailSummary{Name: jail, BannedIPs: ips}, nil
}

// UnbanIP removes one IP from a jail ban list.
func (c *Client) UnbanIP(ctx context.Context, jail, ip string) error {
	jail = strings.TrimSpace(jail)
	ip = strings.TrimSpace(ip)
	if !hostspec.ValidJailName(jail) {
		return ErrInvalidJail
	}
	if !hostspec.ValidIP(ip) {
		return ErrInvalidIP
	}
	out, err := c.run(ctx, "set", jail, "unbanip", ip)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("fail2ban unban: %s", msg)
	}
	return nil
}

func (c *Client) run(ctx context.Context, args ...string) ([]byte, error) {
	run := c.Run
	if run == nil {
		run = brokerRunner
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	bin := c.Bin
	if bin == "" {
		bin = resolveBin()
	}
	return run(ctx, bin, args...)
}
