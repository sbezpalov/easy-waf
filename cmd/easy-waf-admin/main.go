// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

// easy-waf-admin — emergency maintenance (run as root on appliance).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/easy-waf/easy-waf/internal/admin"
	"github.com/easy-waf/easy-waf/internal/auth"
	"github.com/easy-waf/easy-waf/internal/cli"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/engine"
	"github.com/easy-waf/easy-waf/internal/enroll"
	"github.com/easy-waf/easy-waf/internal/store"
)

func main() {
	if cli.PrintVersion(os.Args[1:], os.Stdout, "easy-waf-admin") {
		return
	}

	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "disable-totp":
		disableTOTPCLI()
	case "reset-control-panel-access":
		resetManagementACLCLI()
	case "management-config":
		managementConfig()
	case "reset-appliance":
		resetAppliance()
	case "factory-reset":
		factoryReset()
	case "apply-edge":
		applyEdgeCLI()
	case "print-enrollment":
		printEnrollment()
	case "doctor":
		runDoctorCLI()
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin reset-control-panel-access [-env-file path] [-state-dir path]")
	fmt.Fprintln(os.Stderr, "      Resets management CIDR allowlist to defaults and binds API to loopback in env file.")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin management-config [-env-file path] [-state-dir path] [-database-url URL]")
	fmt.Fprintln(os.Stderr, "      Prints management listen addresses (env) and GUI/API source CIDRs (database).")
	fmt.Fprintln(os.Stderr, "      Optional: -listen-loopback | -listen-lan | -listen-http ADDR -listen-https ADDR")
	fmt.Fprintln(os.Stderr, "                -management-cidrs '10.0.0.0/8,...' | -default-management-cidrs")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin reset-appliance [-state-dir path] [-env-file path] [-database-url URL] [-bootstrap-credentials] [-credentials-out path] -confirm RESET")
	fmt.Fprintln(os.Stderr, "      Factory reset: truncates DB config tables and clears generated state (preferred).")
	fmt.Fprintln(os.Stderr, "      -bootstrap-credentials (root): new random 19-char DB password + EASY_WAF_ADMIN_TOKEN, updates env file, then wipes; GUI requires one-time enrollment after API start.")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin factory-reset [-state-dir path] [-env-file path] [-database-url URL] [-bootstrap-credentials] [-credentials-out path] -i-am-sure")
	fmt.Fprintln(os.Stderr, "      Same as reset-appliance (legacy flag name).")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin disable-totp -user NAME [-env-file path] [-database-url URL]")
	fmt.Fprintln(os.Stderr, "      Turn off two-factor sign-in for a panel user (lost phone and recovery codes).")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin print-enrollment [-state-dir path]")
	fmt.Fprintln(os.Stderr, "      Print the one-time operator enrollment secret from the root-only 0600 file (stdout only; never journal).")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin apply-edge [-env-file path] [-state-dir path] [-database-url URL] [-label text]")
	fmt.Fprintln(os.Stderr, "      Re-render HAProxy config from PostgreSQL and reload-or-start haproxy (root; same as API POST /apply).")
	fmt.Fprintln(os.Stderr, "  easy-waf-admin doctor [-env-file path] [-state-dir path] [-database-url URL] [-json]")
	fmt.Fprintln(os.Stderr, "      Run full appliance diagnostic check (database, haproxy, systemd services, storage, geoip, certs).")
	fmt.Fprintln(os.Stderr, "Environment: DATABASE_URL (required unless -database-url is passed or readable from -env-file; management-config reads -env-file by default)")
}

// performBootstrapAndWipe rotates the PostgreSQL role password and EASY_WAF_ADMIN_TOKEN, writes env file, then wipes appliance tables/state.
func performBootstrapAndWipe(ctx context.Context, envFile, stateDir, credOut, databaseURL string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("bootstrap-credentials requires root (run with sudo)")
	}
	dsnIn, err := admin.ResolveDatabaseURL(envFile, databaseURL)
	if err != nil {
		return err
	}
	parts, err := admin.ParsePostgresURL(dsnIn)
	if err != nil {
		return fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	h := strings.ToLower(parts.Host)
	if h != "" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return fmt.Errorf("bootstrap-credentials only supports PostgreSQL on this host (127.0.0.1/localhost); got %q — rotate the role on the remote server manually, then use reset without -bootstrap-credentials", parts.Host)
	}
	dbPass, err := admin.RandomAlphanumericPassword(19)
	if err != nil {
		return err
	}
	// Must clear auth.MinLegacyTokenLen, or the API ignores the token it just
	// wrote and the recovery path hands the operator a credential that can never
	// authenticate. It generated 19 characters against a floor of 24.
	adminTok, err := admin.RandomAlphanumericPassword(auth.MinLegacyTokenLen + 8)
	if err != nil {
		return err
	}
	if err := admin.AlterPostgresRolePassword(parts.User, dbPass); err != nil {
		return fmt.Errorf("postgres ALTER USER: %w", err)
	}
	newDSN := admin.BuildPostgresURL(parts.User, dbPass, parts)
	if err := admin.UpsertEnvKey(envFile, "DATABASE_URL", newDSN); err != nil {
		return fmt.Errorf("write DATABASE_URL to %s: %w", envFile, err)
	}
	if err := admin.UpsertEnvKey(envFile, "EASY_WAF_ADMIN_TOKEN", adminTok); err != nil {
		return fmt.Errorf("write EASY_WAF_ADMIN_TOKEN to %s: %w", envFile, err)
	}
	st, err := store.OpenPostgres(newDSN)
	if err != nil {
		return fmt.Errorf("connect with new DATABASE_URL: %w", err)
	}
	defer st.Close()
	report := fmt.Sprintf(`easy-waf automated bootstrap — %s

DATABASE_URL=%s
EASY_WAF_ADMIN_TOKEN=%s

GUI operator: after easy-waf-api starts, run: easy-waf-admin print-enrollment
Then POST /api/v1/auth/enroll with that secret and a new password. Do not log the secret.

Delete this file after copying secrets to your vault.
`, time.Now().UTC().Format(time.RFC3339), newDSN, adminTok)
	return finishBootstrap(ctx, st, stateDir, credOut, report)
}

// finishBootstrap writes the one-shot report before deleting appliance data.
// A report that cannot be saved leaves the database and the state directory
// alone. The new role password is already in the env file, so the operator
// can retry without having lost the previous configuration.
func finishBootstrap(ctx context.Context, st *store.Store, stateDir, credOut, report string) error {
	if err := admin.WriteBootstrapReport(credOut, report); err != nil {
		return fmt.Errorf("write credentials report: %w", err)
	}
	return wipeApplianceData(ctx, st, stateDir)
}

func logPostBootstrapHints(credPath string) {
	if credPath == "" {
		credPath = admin.DefaultBootstrapReportPath
	}
	log.Printf("credentials written to %s (mode 0600) — copy to your vault, then delete the file", credPath)
	log.Print("next: systemctl restart easy-waf-api easy-waf-acmed")
	log.Print("hint: first API start writes a one-time enrollment secret (0600); print it with: easy-waf-admin print-enrollment")
	log.Print("hint: bootstrap did not change EASY_WAF_LISTEN_* — LAN GUI is HTTPS :8443 by default (management HTTP is off unless loopback or EASY_WAF_ALLOW_INSECURE_HTTP=1)")
}

func resetManagementACLCLI() {
	if err := runResetManagementACLCLI(); err != nil {
		log.Fatal(err)
	}
}

func runResetManagementACLCLI() error {
	fs := flag.NewFlagSet("reset-management-acl", flag.ExitOnError)
	envFile := fs.String("env-file", "/etc/easy-waf/easy-waf.env", "path to easy-waf.env")
	stateDir := fs.String("state-dir", "/var/lib/easy-waf", "state directory")
	_ = fs.Parse(os.Args[2:])

	st, err := openStoreFromEnvFile(*envFile, "")
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := context.Background()
	eng := engine.New(*stateDir, st, config.DefaultSettings(*stateDir))
	if _, err := eng.UpdateSettings(ctx, func(gs config.GlobalSettings) (config.GlobalSettings, error) {
		gs.ManagementAllowedCIDRs = config.DefaultManagementCIDRs()
		return gs, nil
	}); err != nil {
		return fmt.Errorf("reset management CIDRs: %w", err)
	}
	log.Print("reset management_allowed_cidrs to defaults in database")

	if err := admin.UpsertEnvKey(*envFile, "EASY_WAF_LISTEN_HTTP", "127.0.0.1:8000"); err != nil {
		return fmt.Errorf("update env file: %w", err)
	}
	if err := admin.UpsertEnvKey(*envFile, "EASY_WAF_LISTEN_HTTPS", "127.0.0.1:8443"); err != nil {
		return fmt.Errorf("update env file: %w", err)
	}
	_ = admin.RemoveEnvKey(*envFile, "EASY_WAF_LISTEN")
	log.Printf("set EASY_WAF_LISTEN_HTTP=127.0.0.1:8000 EASY_WAF_LISTEN_HTTPS=127.0.0.1:8443 in %s", *envFile)
	log.Print("next: systemctl restart easy-waf-api.service")
	log.Print("note: management binds to loopback only — GUI from another host needs SSH tunnel, or set EASY_WAF_LISTEN_HTTPS=0.0.0.0:8443 (LAN TLS) then restart easy-waf-api; cleartext LAN HTTP requires EASY_WAF_ALLOW_INSECURE_HTTP=1 (discouraged); align nftables (EASY_WAF_NFT_MGMT_LAN)")
	log.Print("optional: review nftables ruleset at /etc/nftables/easy-waf.nft if management ports are too open")
	return nil
}

const resetConfirmToken = "RESET"

// wipeApplianceData truncates configuration tables and recreates empty state subdirectories.
func wipeApplianceData(ctx context.Context, st *store.Store, stateDir string) error {
	if err := st.FactoryReset(ctx); err != nil {
		return fmt.Errorf("database factory reset: %w", err)
	}
	log.Print("truncated configuration tables")

	err := wipeStateSubdirs(stateDir)
	log.Printf("recreated empty state subdirs under %s", stateDir)
	maybeChownStateDirToServiceUser(stateDir)
	return err
}

func wipeStateSubdirs(stateDir string) error {
	sub := []struct {
		rel  string
		perm os.FileMode
	}{
		{rel: "haproxy", perm: 0o750},
		{rel: "revisions", perm: 0o750},
		{rel: "certs", perm: 0o750},
		{rel: "acme", perm: 0o750},
		{rel: filepath.Join("acme", "webroot"), perm: 0o755},
		{rel: "secrets", perm: 0o700},
		{rel: "staging", perm: 0o750},
		{rel: "geoip", perm: 0o750},
	}
	var errs []error
	for _, entry := range sub {
		p := filepath.Join(stateDir, entry.rel)
		if err := os.RemoveAll(p); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", p, err))
			continue
		}
		if err := os.MkdirAll(p, entry.perm); err != nil {
			errs = append(errs, fmt.Errorf("mkdir %s: %w", p, err))
			continue
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(p, entry.perm); err != nil {
				errs = append(errs, fmt.Errorf("chmod %s: %w", p, err))
			}
		}
	}
	return errors.Join(errs...)
}

// maybeChownStateDirToServiceUser ensures easy-waf-api (User=easy-waf) can write secrets/ and certs/
// after a root-run wipe recreated directories as root:root.
func maybeChownStateDirToServiceUser(stateDir string) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		return
	}
	cmd := exec.Command("chown", "-R", "easy-waf:easy-waf", stateDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("warning: chown %s to easy-waf:easy-waf: %v: %s", stateDir, err, strings.TrimSpace(string(out)))
		return
	}
	log.Printf("chowned %s to easy-waf:easy-waf (API/ACME can write state)", stateDir)
}

func logPostWipeHints() {
	log.Print("next: ensure DATABASE_URL in /etc/easy-waf/easy-waf.env matches PostgreSQL user password (see scripts/lib/db-password.sh if install rotated it)")
	log.Print("next: systemctl restart easy-waf-api easy-waf-acmed")
	log.Print("hint: first API start writes a one-time enrollment secret; print it locally with easy-waf-admin print-enrollment")
}

func resetAppliance() {
	fs := flag.NewFlagSet("reset-appliance", flag.ExitOnError)
	stateDir := fs.String("state-dir", "/var/lib/easy-waf", "state directory")
	envFile := fs.String("env-file", "/etc/easy-waf/easy-waf.env", "path to easy-waf.env (for bootstrap and DATABASE_URL lookup)")
	databaseURL := fs.String("database-url", "", "optional: postgres URL for this command only (overrides DATABASE_URL)")
	bootstrap := fs.Bool("bootstrap-credentials", false, "rotate postgres role password + EASY_WAF_ADMIN_TOKEN, update env file, then wipe (requires root)")
	credOut := fs.String("credentials-out", admin.DefaultBootstrapReportPath, "path for generated secrets report (0600)")
	confirm := fs.String("confirm", "", fmt.Sprintf("must be %q to erase all appliance configuration", resetConfirmToken))
	_ = fs.Parse(os.Args[2:])

	if *confirm != resetConfirmToken {
		log.Fatalf("refusing: pass -confirm %s to erase all appliance configuration (DB + state under %s)", resetConfirmToken, *stateDir)
	}

	ctx := context.Background()
	if *bootstrap {
		if err := performBootstrapAndWipe(ctx, *envFile, *stateDir, *credOut, *databaseURL); err != nil {
			log.Fatal(err)
		}
		logPostBootstrapHints(*credOut)
		return
	}

	err := func() error {
		st, err := openStoreFromEnvFile(*envFile, *databaseURL)
		if err != nil {
			return err
		}
		defer st.Close()
		return wipeApplianceData(ctx, st, *stateDir)
	}()
	if err != nil {
		log.Fatal(err)
	}
	logPostWipeHints()
}

func factoryReset() {
	fs := flag.NewFlagSet("factory-reset", flag.ExitOnError)
	sure := fs.Bool("i-am-sure", false, "required to proceed (prefer: reset-appliance -confirm RESET)")
	stateDir := fs.String("state-dir", "/var/lib/easy-waf", "state directory")
	envFile := fs.String("env-file", "/etc/easy-waf/easy-waf.env", "path to easy-waf.env (for bootstrap and DATABASE_URL lookup)")
	databaseURL := fs.String("database-url", "", "optional: postgres URL for this command only (overrides DATABASE_URL)")
	bootstrap := fs.Bool("bootstrap-credentials", false, "rotate postgres role password + EASY_WAF_ADMIN_TOKEN, update env file, then wipe (requires root)")
	credOut := fs.String("credentials-out", admin.DefaultBootstrapReportPath, "path for generated secrets report (0600)")
	_ = fs.Parse(os.Args[2:])

	if !*sure {
		log.Fatal("refusing: pass -i-am-sure to confirm full data wipe (or use: reset-appliance -confirm RESET)")
	}

	ctx := context.Background()
	if *bootstrap {
		if err := performBootstrapAndWipe(ctx, *envFile, *stateDir, *credOut, *databaseURL); err != nil {
			log.Fatal(err)
		}
		logPostBootstrapHints(*credOut)
		return
	}

	err := func() error {
		st, err := openStoreFromEnvFile(*envFile, *databaseURL)
		if err != nil {
			return err
		}
		defer st.Close()
		return wipeApplianceData(ctx, st, *stateDir)
	}()
	if err != nil {
		log.Fatal(err)
	}
	logPostWipeHints()
}

func printEnrollment() {
	fs := flag.NewFlagSet("print-enrollment", flag.ExitOnError)
	stateDir := fs.String("state-dir", "/var/lib/easy-waf", "state directory")
	_ = fs.Parse(os.Args[2:])
	secret, err := enroll.ReadFile(*stateDir)
	if err != nil {
		if os.IsNotExist(err) {
			log.Fatal("no pending enrollment secret (already consumed, or easy-waf-api has not issued one yet)")
		}
		log.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, secret)
}

func runDoctorCLI() {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	envFile := fs.String("env-file", "/etc/easy-waf/easy-waf.env", "environment file")
	stateDir := fs.String("state-dir", "/var/lib/easy-waf", "state directory")
	databaseURL := fs.String("database-url", "", "PostgreSQL URL")
	jsonOutput := fs.Bool("json", false, "output report as JSON")
	_ = fs.Parse(os.Args[2:])

	opts := admin.DoctorOptions{
		StateDir:    *stateDir,
		EnvFile:     *envFile,
		DatabaseURL: *databaseURL,
	}

	report := admin.RunDoctor(context.Background(), opts)

	if *jsonOutput {
		if err := admin.PrintJSONReport(os.Stdout, report); err != nil {
			log.Fatal(err)
		}
	} else {
		admin.PrintHumanReport(os.Stdout, report)
	}

	if report.Failed > 0 {
		os.Exit(1)
	}
}
