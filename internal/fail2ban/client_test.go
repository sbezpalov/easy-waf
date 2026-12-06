// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package fail2ban

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestClient_Overview_pingAndJails(t *testing.T) {
	calls := 0
	c := &Client{
		Bin: "/usr/bin/fail2ban-client",
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			calls++
			switch strings.Join(args, " ") {
			case "ping":
				return []byte("Server replied: pong\n"), nil
			case "status":
				return []byte("` - Jail list:\tsshd, other\n"), nil
			case "status other":
				return nil, errors.New("jail unavailable")
			case "status sshd":
				return []byte("` - Banned IP list:\t1.2.3.4\n"), nil
			default:
				return nil, errors.New("unexpected: " + strings.Join(args, " "))
			}
		},
	}
	ov, err := c.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ov.Status.Running {
		t.Fatalf("status: %+v", ov.Status)
	}
	if len(ov.Jails) != 2 || ov.Jails[0].Name != "sshd" || len(ov.Jails[0].BannedIPs) != 1 ||
		ov.Jails[1].Name != "other" || !ov.Jails[1].Unavailable {
		t.Fatalf("jails: %+v", ov.Jails)
	}
	if calls < 3 {
		t.Fatalf("expected >=3 calls, got %d", calls)
	}
}

func TestClient_run_usesInjectedRunner(t *testing.T) {
	var got []string
	c := &Client{
		Run: func(_ context.Context, bin string, args ...string) ([]byte, error) {
			got = append([]string{bin}, args...)
			return []byte("pong"), nil
		},
	}
	out, err := c.run(context.Background(), "ping")
	if err != nil || !strings.Contains(string(out), "pong") {
		t.Fatalf("run: out=%q err=%v", out, err)
	}
	if len(got) != 2 || got[1] != "ping" {
		t.Fatalf("runner argv: %v", got)
	}
}

func TestClient_UnbanIP_validation(t *testing.T) {
	c := &Client{Run: func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("Run must not be called for invalid jail/ip")
		return nil, nil
	}}
	err := c.UnbanIP(context.Background(), "../evil", "1.2.3.4")
	if !errors.Is(err, ErrInvalidJail) {
		t.Fatalf("jail: %v", err)
	}
	err = c.UnbanIP(context.Background(), "sshd", "not-ip")
	if !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("ip: %v", err)
	}
}

func TestClient_Overview_StoppedDaemonVsNotInstalled(t *testing.T) {
	t.Run("stopped daemon socket missing is installed not running", func(t *testing.T) {
		c := &Client{Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Failed to access socket path: /var/run/fail2ban/fail2ban.sock: No such file or directory\n"), errors.New("exit status 255")
		}}
		ov, err := c.Overview(context.Background())
		if err != nil {
			t.Fatalf("unexpected error for stopped daemon: %v", err)
		}
		if !ov.Status.Installed || ov.Status.Running {
			t.Fatalf("expected Installed=true Running=false, got %+v", ov.Status)
		}
	})

	t.Run("missing binary returns ErrNotInstalled", func(t *testing.T) {
		for _, tc := range []struct {
			out []byte
			err error
		}{
			{[]byte("fail2ban-client not found"), errors.New("exit status 127")},
			{nil, exec.ErrNotFound},
		} {
			c := &Client{Run: func(context.Context, string, ...string) ([]byte, error) {
				return tc.out, tc.err
			}}
			ov, err := c.Overview(context.Background())
			if !errors.Is(err, ErrNotInstalled) {
				t.Fatalf("expected ErrNotInstalled, got %v (status=%+v)", err, ov.Status)
			}
			if ov.Status.Installed {
				t.Fatalf("expected Installed=false, got %+v", ov.Status)
			}
		}
	})
}
