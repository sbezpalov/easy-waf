// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/certificate"

	"github.com/easy-waf/easy-waf/internal/acme"
	"github.com/easy-waf/easy-waf/internal/cli"
	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/easy-waf/easy-waf/internal/engine"
	"github.com/easy-waf/easy-waf/internal/envflag"
	"github.com/easy-waf/easy-waf/internal/notify"
	"github.com/easy-waf/easy-waf/internal/store"
)

const (
	// renewWindow: ready ACME certificates are renewed this long before expiry.
	renewWindow = 30 * 24 * time.Hour
	// staleIssuing: a row still 'issuing' after this long belongs to a worker
	// that died mid-issuance; it is claimed again. Lego's own timeouts, DNS
	// propagation included, finish well inside it.
	staleIssuing = time.Hour
	// issueTimeout bounds an owned child issuance, then the apply-lock wait
	// and certificate writes. The child and parent enforce its hard deadline
	// even when the SDK ignores context. HAProxy apply has its own budget.
	issueTimeout = acme.IssueProcessTimeout
	// claimMargin leaves time before the claimed row becomes reclaimable,
	// even if the query or subsequent setup is slow.
	claimMargin = 5 * time.Minute
	// minIssueBudget: an issuance is not started with less time than this
	// left before the claim goes stale. It would only time out (DNS-01
	// propagation alone can take minutes) and be charged an attempt and a
	// backoff for a deadline the worker imposed; the row waits for the next
	// round instead.
	minIssueBudget = 15 * time.Minute
	// applyTimeout bounds the HAProxy apply after a successful issuance. The
	// certificate is stored by then, so it is not tied to the claim deadline;
	// a stop signal cancels it (Apply rolls back cleanly) instead of letting
	// systemd kill the process mid-apply, and the worker's reconcile takes the
	// certificate live on the next tick or start.
	applyTimeout = 5 * time.Minute
	// dbTimeout bounds the per-tick settings load and claim queries.
	dbTimeout = 30 * time.Second
)

// ACME worker (architecture C): issues and renews certificates (HTTP-01 and DNS-01) using shared PostgreSQL state.
func main() {
	if cli.PrintVersion(os.Args[1:], os.Stdout, "easy-waf-acmed") {
		return
	}

	if child, code := issueChildEntry(); child {
		os.Exit(code)
	}
	dsn := strings.TrimSpace(strings.ReplaceAll(os.Getenv("DATABASE_URL"), "\r", ""))
	if dsn == "" {
		log.Fatal("DATABASE_URL is required; check /etc/easy-waf/easy-waf.env")
	}
	stateDir := strings.TrimSpace(os.Getenv("EASY_WAF_STATE_DIR"))
	if stateDir == "" {
		stateDir = "/var/lib/easy-waf"
	}
	_ = os.MkdirAll(stateDir, 0o750)

	st, err := store.OpenPostgres(dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()

	eng := engine.New(stateDir, st, config.DefaultSettings(stateDir))
	tick := parseACMETick(os.Getenv("EASY_WAF_ACME_TICK"))

	log.Printf("easy-waf-acmed started state=%s tick=%s", stateDir, tick)

	// SIGTERM/SIGINT stop the loop: no new claims, no further sleeps. An
	// issuance already running keeps going under its own deadline
	// (issueTimeout) until systemd's stop timeout kills the process; a row
	// cut off that way is reclaimed after staleIssuing. A second signal
	// terminates at once.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // restore default handling for a second signal
	}()
	w := &worker{eng: eng}
	for {
		w.warnAboutCertificates(ctx, st)
		w.runOnce(ctx, st)
		select {
		case <-ctx.Done():
			log.Printf("easy-waf-acmed stopping")
			return
		case <-time.After(tick):
		}
	}
}

func issueChildEntry() (bool, int) {
	if len(os.Args) == 2 && os.Args[1] == acme.IssueChildArg {
		return true, acme.RunIssueChild(os.Stdin, os.Stdout)
	}
	return false, 0
}

func parseACMETick(raw string) time.Duration {
	const defaultTick = 30 * time.Second
	v := strings.TrimSpace(raw)
	if v == "" {
		return defaultTick
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		log.Printf("acmed: invalid EASY_WAF_ACME_TICK %q, using %s", raw, defaultTick)
		return defaultTick
	}
	if d < time.Second {
		log.Printf("acmed: EASY_WAF_ACME_TICK %s below minimum, clamping to 1s", d)
		return time.Second
	}
	return d
}

// worker carries what acmed keeps between ticks.
type worker struct {
	eng *engine.Engine
	// lastTry is when reconcile last attempted an apply that failed.
	lastTry time.Time
	// lastWarned is when warnAboutCertificates last read the certificates.
	lastWarned time.Time
}

// reconcileRetry spaces out reconcile attempts after a failed apply.
const reconcileRetry = 5 * time.Minute

// certificateWarningInterval keeps the journal warning daily, not per tick.
const certificateWarningInterval = 24 * time.Hour

// certificateWarnings renders a journal line for each certificate needing attention.
func certificateWarnings(certs []config.Certificate, now time.Time) []string {
	var lines []string
	for i := range certs {
		c := &certs[i]
		why := config.CertificateAttention(c, now)
		if why == "" {
			continue
		}
		line := fmt.Sprintf("acmed: WARNING certificate %q needs attention: %s", c.PrimaryDomain, why)
		if c.LastError != "" {
			line += fmt.Sprintf(" (last error: %q)", c.LastError)
		}
		lines = append(lines, line)
	}
	return lines
}

// warnAboutCertificates runs before issuing, and not from runOnce, because an
// acmed with no ACME email stays idle and its certificates still expire.
func (w *worker) warnAboutCertificates(ctx context.Context, st *store.Store) {
	if !w.lastWarned.IsZero() && time.Since(w.lastWarned) < certificateWarningInterval {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	certs, err := st.ListCertificates(qctx)
	if err != nil {
		log.Printf("acmed: list certificates: %v", err)
		return
	}
	w.lastWarned = time.Now()
	now := time.Now().UTC()
	for _, line := range certificateWarnings(certs, now) {
		log.Print(line)
	}
	w.notifyCertificateAttention(qctx, certs, now)
}

// notifyCertificateAttention posts the same daily warning to notify_webhook_url
// when one is set. The URL is not logged.
func (w *worker) notifyCertificateAttention(ctx context.Context, certs []config.Certificate, now time.Time) {
	if w.eng == nil {
		return
	}
	if err := w.eng.LoadSettings(ctx); err != nil {
		log.Printf("acmed: notification settings: %v", err)
		return
	}
	gs := w.eng.Settings()
	if !notify.Enabled(gs) {
		return
	}
	notices := notify.Notices(certs, now)
	if len(notices) == 0 {
		return
	}
	nctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := notify.SendCertificateAttention(nctx, gs, notices); err != nil {
		log.Printf("acmed: certificate notification failed: %v", err)
	}
}

// startACMEClaimHeartbeat refreshes the claim stamp during a long Obtain so
// another worker does not reclaim an overlapping in-flight issuance.
func startACMEClaimHeartbeat(ctx context.Context, st *store.Store, c *config.Certificate) func() {
	return startClaimHeartbeat(ctx, 5*time.Minute, dbTimeout, func(hctx context.Context) {
		if err := st.TouchCertificateACMEClaim(hctx, c); err != nil {
			log.Printf("acme id=%s: claim heartbeat: %v", c.ID, err)
		}
	})
}

// applyPendingPath is the legacy pre-migration-027 marker. New publications
// record apply intent transactionally in PostgreSQL; keep reading the old marker
// until a successful reconcile so an upgrade does not discard pending work.
func applyPendingPath(stateDir string) string {
	return filepath.Join(stateDir, "acme", "apply-pending")
}

func applyPending(stateDir string) (bool, error) {
	info, err := os.Lstat(applyPendingPath(stateDir))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect legacy apply marker: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("legacy apply marker must be a regular file")
	}
	return true, nil
}

func clearApplyPending(stateDir string) error {
	if err := os.Remove(applyPendingPath(stateDir)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("clear legacy apply marker: %w", err)
	}
	return nil
}

// reconcile applies the edge while a certificate acmed stored is not live
// yet: the apply right after the issuance failed, was cancelled by a stop, or
// the process died in between. After a failed attempt it waits
// reconcileRetry, unless a new issuance resets the wait.
func (w *worker) reconcile(ctx context.Context) {
	if envflag.Enabled("EASY_WAF_ACME_SKIP_APPLY") {
		return
	}
	if !w.lastTry.IsZero() && time.Since(w.lastTry) < reconcileRetry {
		return
	}
	applied, err := reconcileCertificateApplies(ctx, w.eng, "acme-reconcile")
	if err != nil {
		w.lastTry = time.Now()
		log.Printf("acmed: a stored certificate may not be live; apply failed, retrying in %s: %v", reconcileRetry, err)
		return
	}
	w.lastTry = time.Time{}
	if applied {
		log.Printf("acmed: applied a stored certificate that was not live yet")
	}
}

// Snapshot before render and acknowledge only those exact publication tokens.
// A publication committed during/after apply keeps its newer token for retry.
// Failure, stop or a crash before acknowledgement leaves committed work intact.
func reconcileCertificateApplies(ctx context.Context, eng *engine.Engine, label string) (bool, error) {
	legacy, err := applyPending(eng.StateDir)
	if err != nil {
		return false, err
	}
	qctx, cancel := context.WithTimeout(ctx, dbTimeout)
	tokens, err := eng.Store.PendingCertificateACMEApplies(qctx)
	cancel()
	if err != nil {
		return false, fmt.Errorf("read pending certificate applies: %w", err)
	}
	if len(tokens) == 0 && !legacy {
		return false, nil
	}
	actx, acancel := context.WithTimeout(ctx, applyTimeout)
	defer acancel()
	applied, err := eng.ApplyIfChanged(actx, label)
	if err != nil {
		return applied, err
	}
	ackctx, ackcancel := context.WithTimeout(ctx, dbTimeout)
	defer ackcancel()
	if err := eng.Store.AcknowledgeCertificateACMEApplies(ackctx, tokens); err != nil {
		return applied, fmt.Errorf("acknowledge certificate applies: %w", err)
	}
	if legacy {
		if err := clearApplyPending(eng.StateDir); err != nil {
			return applied, err
		}
	}
	return applied, nil
}

// runOnce takes stored certificates live if needed, loads settings, claims
// due certificates and issues them.
func (w *worker) runOnce(ctx context.Context, st *store.Store) {
	eng := w.eng
	lctx, lcancel := context.WithTimeout(ctx, dbTimeout)
	err := eng.LoadSettings(lctx)
	lcancel()
	if err != nil {
		log.Printf("settings: %v", err)
		return
	}
	w.reconcile(ctx)
	if eng.Settings().ACMEEmail == "" {
		log.Printf("acmed: ACMEEmail not set in global settings — idle")
		return
	}

	qctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	now := time.Now().UTC()
	due, err := st.ClaimCertificatesACME(qctx, store.ACMEClaimWindow{
		Now:          now,
		RenewBefore:  now.Add(renewWindow),
		StaleIssuing: staleIssuing,
		// This worker issues synchronously. Reserve only the attempt it can
		// start now; queued rows remain available to other workers/next ticks.
		Limit: 1,
	})
	if err != nil {
		log.Printf("claim certificates: %v", err)
	}
	claimExpires := now.Add(staleIssuing - claimMargin)
	for i := range due {
		if ctx.Err() != nil {
			// Shutting down: leave the rest claimed; they are picked up again
			// once staleIssuing has passed.
			return
		}
		deadline := time.Now().Add(issueTimeout)
		if claimExpires.Before(deadline) {
			deadline = claimExpires
		}
		if time.Until(deadline) < minIssueBudget {
			// Too little time before the claim goes stale: leave the rest to
			// be reclaimed rather than start an issuance bound to fail.
			log.Printf("acmed: %d claimed certificate(s) left for the next round", len(due)-i)
			return
		}
		ictx, icancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
		if stored := issueOne(ictx, ctx, eng, st, &due[i]); stored {
			// A fresh certificate is waiting: retry its apply on the next
			// tick rather than after an earlier failure's backoff.
			w.lastTry = time.Time{}
		}
		icancel()
	}
}

// issueOne issues c under ctx. stop is the process lifecycle context: it
// cancels the HAProxy apply that follows a successful issuance; if that
// apply does not succeed, the transactional apply token makes the worker's
// reconcile take the certificate live. It reports whether the certificate
// was stored but its apply did not succeed.
func issueOne(ctx, stop context.Context, eng *engine.Engine, st *store.Store, c *config.Certificate) (pending bool) {
	email := eng.Settings().ACMEEmail
	webroot := eng.Settings().ACMEWebrootPath
	if webroot == "" {
		webroot = filepath.Join(eng.StateDir, "acme", "webroot")
	}
	accountKey := filepath.Join(eng.StateDir, "acme", "account.pem")

	domains := append([]string{c.PrimaryDomain}, c.SAN...)

	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	if mode == "" {
		mode = "http-01"
	}

	staging := c.Staging || eng.Settings().ACMEStaging

	var res *certificate.Resource
	var err error

	stopHB := startACMEClaimHeartbeat(ctx, st, c)
	switch mode {
	case "dns-01", "http-01":
		envFile := strings.TrimSpace(c.DNSCredentialsEnvFile)
		if mode == "dns-01" && envFile == "" {
			err = fmt.Errorf("dns-01: dns_credentials_env_file must point to a root-readable env file on the appliance")
			break
		}
		executable, executableErr := os.Executable()
		if executableErr != nil {
			err = executableErr
			break
		}
		log.Printf("acme issue started id=%s mode=%q", c.ID, mode)
		res, err = acme.IssueInProcess(ctx, executable, acme.IssueRequest{Email: email, Domains: domains,
			Mode: mode, Staging: staging, AccountKeyPath: accountKey, WebrootPath: webroot,
			DNSProvider: strings.TrimSpace(c.DNSProvider), DNSCredentialsEnvFile: envFile, DNSResolvers: eng.Settings().ACMEDNSResolvers})
	default:
		err = fmt.Errorf("unsupported certificate mode %q (use http-01 or dns-01)", c.Mode)
	}
	stopHB()

	if err == nil {
		// Heartbeat once more before Complete so a slow apply-lock wait cannot
		// look like a dead worker to reclaim.
		_ = st.TouchCertificateACMEClaim(ctx, c)
		err = completeIssuance(
			func(fn func() error) error { return eng.WithApplyLock(ctx, fn) },
			func() error {
				return st.CompleteCertificateACME(ctx, c, func() (store.ACMEResult, error) {
					full, key, nb, na, werr := acme.WriteCertificateResource(eng.StateDir, c.ID, res)
					return store.ACMEResult{FullchainPath: full, KeyPath: key, NotBefore: nb, NotAfter: na, Mode: mode}, werr
				})
			},
			func() (string, error) {
				return acme.SaveOrphanCertificateResource(eng.StateDir, c.ID, res)
			},
			c.ID,
			res != nil,
		)
	}
	if errors.Is(err, store.ErrACMEClaimLost) {
		if res == nil {
			log.Printf("acme id=%s: row changed during issuance; result discarded", c.ID)
		}
		return
	}
	if err != nil {
		next := time.Now().Add(acme.RetryBackoff(c.ACMEAttempts + 1))
		// The failure may be the issuance deadline itself: record it on a
		// fresh short deadline, or the row would stay 'issuing' until
		// staleIssuing instead of getting its retry time.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
		defer cancel()
		if ferr := st.FailCertificateACME(ctx, c, err.Error(), next); ferr != nil && !errors.Is(ferr, store.ErrACMEClaimLost) {
			log.Printf("acme id=%s: record failure: %v", c.ID, ferr)
		}
		_ = st.AppendAudit(ctx, "acme.failed", map[string]string{"id": c.ID, "error": err.Error(), "next_attempt_at": next.UTC().Format(time.RFC3339)})
		log.Printf("acme issue failed id=%s mode=%s attempt=%d next=%s: %v", c.ID, mode, c.ACMEAttempts+1, next.UTC().Format(time.RFC3339), err)
		return
	}
	// Ready paths and their apply token were committed together. Audit/apply
	// failure or process death cannot lose the pending publication.
	_ = st.AppendAudit(ctx, "acme.issued", map[string]string{"id": c.ID, "domains": strings.Join(domains, ","), "mode": mode})

	if envflag.Enabled("EASY_WAF_ACME_SKIP_APPLY") {
		return true
	}
	if _, err := reconcileCertificateApplies(stop, eng, "acme"); err != nil {
		log.Printf("apply after acme failed; the edge is reconciled on a later tick or start: %v", err)
		return true
	}
	return false
}

func completeIssuance(lockFn func(func() error) error, completeFn func() error, saveOrphanFn func() (string, error), certID string, hasRes bool) error {
	var committed bool
	lockErr := lockFn(func() error {
		if err := completeFn(); err != nil {
			return err
		}
		committed = true
		return nil
	})
	if committed {
		if lockErr != nil {
			log.Printf("acme id=%s: certificate committed, apply lock release failed: %v", certID, lockErr)
		}
		return nil
	}
	if lockErr != nil && hasRes {
		if dir, oerr := saveOrphanFn(); oerr != nil {
			log.Printf("acme id=%s: persistence failed after Obtain; orphan PEM save failed: %v", certID, oerr)
		} else {
			log.Printf("acme id=%s: persistence failed after Obtain; orphan PEMs kept under %s", certID, dir)
		}
	}
	return lockErr
}
