// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"net/http"
	"strings"
	"sync"

	"github.com/easy-waf/easy-waf/internal/config"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// PrometheusExporter holds easy-waf metrics in a dedicated registry (not prometheus.DefaultRegisterer).
type PrometheusExporter struct {
	mu  sync.Mutex
	reg *prometheus.Registry

	haproxyFrontendReqTotal    *prometheus.CounterVec
	haproxyFrontendDeniedTotal *prometheus.CounterVec
	haproxyFrontendReqRate     *prometheus.GaugeVec
	haproxyBackendSessions     *prometheus.GaugeVec
	haproxyBackendUp           *prometheus.GaugeVec
	haproxyBackendRespTotal    *prometheus.CounterVec
	haproxyBackendRespTimeMS   *prometheus.GaugeVec
	haproxyStatsAvailable      bool
	certDaysRemaining          *certDaysCollector
	crowdSecDecisions          *crowdSecDecisionCollector
	ipblEntries                *prometheus.GaugeVec
	appsTotal                  *appsTotalCollector
	applyTotal                 prometheus.Counter
	applyErrors                prometheus.Counter

	feReqSeen    map[string]bool
	feReqPrev    map[string]int64
	feDeniedSeen map[string]bool
	feDeniedPrev map[string]int64
	beRespSeen   map[string]bool
	beRespPrev   map[string]int64
}

// NewPrometheusExporter registers all easy_waf_* series on a fresh registry.
func NewPrometheusExporter() *PrometheusExporter {
	reg := prometheus.NewRegistry()
	e := &PrometheusExporter{
		reg:          reg,
		feReqSeen:    make(map[string]bool),
		feReqPrev:    make(map[string]int64),
		feDeniedSeen: make(map[string]bool),
		feDeniedPrev: make(map[string]int64),
		beRespSeen:   make(map[string]bool),
		beRespPrev:   make(map[string]int64),
	}
	e.haproxyFrontendReqTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_frontend_requests_total",
		Help:      "HAProxy frontend response totals; increases by the delta of TotalReqHint between control-plane refreshes (15s).",
	}, []string{"frontend"})
	e.haproxyFrontendDeniedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_frontend_denied_requests_total",
		Help:      "HAProxy frontend denied request totals; increases by the delta of dreq between control-plane refreshes (15s).",
	}, []string{"frontend"})
	e.haproxyFrontendReqRate = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_frontend_req_rate",
		Help:      "HAProxy frontend current request rate (req/s) from show stat.",
	}, []string{"frontend"})
	e.haproxyBackendSessions = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_backend_sessions_current",
		Help:      "HAProxy backend current sessions (scur).",
	}, []string{"backend"})
	e.haproxyBackendUp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_backend_up",
		Help:      "1 for healthy or degraded backends, 0 for unavailable backends. Unknown health is omitted.",
	}, []string{"backend"})
	e.haproxyBackendRespTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_backend_responses_total",
		Help:      "HAProxy backend response totals grouped by status class (2xx, 4xx, 5xx).",
	}, []string{"backend", "code"})
	e.haproxyBackendRespTimeMS = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "easy_waf",
		Name:      "haproxy_backend_response_time_ms",
		Help:      "Average HAProxy backend response time in milliseconds (rtime) over the last 1024 requests.",
	}, []string{"backend"})
	e.certDaysRemaining = &certDaysCollector{
		desc: prometheus.NewDesc(
			"easy_waf_certificate_days_remaining",
			"Days until certificate NotAfter (UTC), when known.",
			[]string{"domain", "mode"},
			nil,
		),
	}
	e.crowdSecDecisions = &crowdSecDecisionCollector{
		countDesc: prometheus.NewDesc("easy_waf_crowdsec_decisions_total",
			"Number of decisions returned by the last successful LAPI sample (requested limit 100).", nil, nil),
		availabilityDesc: prometheus.NewDesc("easy_waf_crowdsec_decision_sample_available",
			"1 when the latest CrowdSec decisions sample succeeded, 0 before the first sample or after a failure.", nil, nil),
	}
	e.ipblEntries = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "easy_waf",
		Name:      "ipbl_entries_total",
		Help:      "IP blacklist row counts: local = enabled DB CIDR rows; external = enabled external feed URLs configured.",
	}, []string{"type"})
	e.appsTotal = &appsTotalCollector{
		desc: prometheus.NewDesc(
			"easy_waf_applications_total",
			"Applications in the store grouped by security.mode.",
			[]string{"mode"},
			nil,
		),
	}
	e.applyTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "easy_waf",
		Name:      "apply_total",
		Help:      "Successful HAProxy apply operations (engine apply after validation).",
	})
	e.applyErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "easy_waf",
		Name:      "apply_errors_total",
		Help:      "Failed apply attempts (API POST /api/v1/apply returning an error).",
	})
	reg.MustRegister(
		e.haproxyFrontendReqTotal,
		e.haproxyFrontendDeniedTotal,
		e.haproxyBackendRespTotal,
		haproxyRuntimeCollector{
			exporter: e,
			availability: prometheus.NewDesc("easy_waf_haproxy_stats_available",
				"1 if the latest HAProxy stats sample succeeded, 0 before the first sample or after a failure.", nil, nil),
			gauges: []*prometheus.GaugeVec{e.haproxyFrontendReqRate, e.haproxyBackendSessions, e.haproxyBackendUp, e.haproxyBackendRespTimeMS},
		},
		e.certDaysRemaining,
		e.crowdSecDecisions,
		e.ipblEntries,
		e.appsTotal,
		e.applyTotal,
		e.applyErrors,
	)
	return e
}

// Handler serves Prometheus text exposition for this registry.
func (e *PrometheusExporter) Handler() http.Handler {
	return promhttp.HandlerFor(e.reg, promhttp.HandlerOpts{Registry: e.reg})
}

// IncApply records one successful apply.
func (e *PrometheusExporter) IncApply() {
	if e == nil {
		return
	}
	e.applyTotal.Inc()
}

// IncApplyError records one failed apply attempt.
func (e *PrometheusExporter) IncApplyError() {
	if e == nil {
		return
	}
	e.applyErrors.Inc()
}

// UpdateFromHAProxyReport refreshes HAProxy metrics. An unavailable sample
// clears current gauges while retaining cumulative counters and their baselines.
func (e *PrometheusExporter) UpdateFromHAProxyReport(rep *HAProxyReport) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	e.haproxyFrontendReqRate.Reset()
	e.haproxyBackendSessions.Reset()
	e.haproxyBackendUp.Reset()
	e.haproxyBackendRespTimeMS.Reset()
	e.haproxyStatsAvailable = rep != nil && rep.Error == ""
	if !e.haproxyStatsAvailable {
		return
	}

	for _, fe := range rep.Frontends {
		name := strings.TrimSpace(fe.Name)
		if name == "" {
			continue
		}
		addCounterDelta(e.feReqSeen, e.feReqPrev, e.haproxyFrontendReqTotal, name, fe.TotalReqHint, name)
		addCounterDelta(e.feDeniedSeen, e.feDeniedPrev, e.haproxyFrontendDeniedTotal, name, fe.DeniedReq, name)
		e.haproxyFrontendReqRate.WithLabelValues(name).Set(float64(fe.ReqRate))
	}

	for _, be := range rep.Backends {
		bn := strings.TrimSpace(be.Name)
		if bn == "" {
			continue
		}
		e.haproxyBackendSessions.WithLabelValues(bn).Set(float64(be.SessionsCur))
		e.haproxyBackendRespTimeMS.WithLabelValues(bn).Set(float64(be.ResponseTimeMS))
		switch be.Health {
		case "healthy", "degraded":
			e.haproxyBackendUp.WithLabelValues(bn).Set(1)
		case "down":
			e.haproxyBackendUp.WithLabelValues(bn).Set(0)
		}
		for _, status := range []struct {
			code string
			val  int64
		}{
			{"2xx", be.HTTP2xx},
			{"4xx", be.HTTP4xx},
			{"5xx", be.HTTP5xx},
		} {
			addCounterDelta(e.beRespSeen, e.beRespPrev, e.haproxyBackendRespTotal, bn+"\x00"+status.code, status.val, bn, status.code)
		}
	}
}

func addCounterDelta(seen map[string]bool, prevMap map[string]int64, vec *prometheus.CounterVec, key string, cur int64, labels ...string) {
	if !seen[key] {
		seen[key] = true
		prevMap[key] = cur
		vec.WithLabelValues(labels...).Add(0)
		return
	}
	prev := prevMap[key]
	prevMap[key] = cur
	if cur < prev {
		// HAProxy restarted or reset its stats table; preserve traffic already
		// observed in the fresh counter instead of emitting a negative jump.
		if cur > 0 {
			vec.WithLabelValues(labels...).Add(float64(cur))
		}
		return
	}
	if delta := cur - prev; delta > 0 {
		vec.WithLabelValues(labels...).Add(float64(delta))
	}
}

type haproxyRuntimeCollector struct {
	exporter     *PrometheusExporter
	availability *prometheus.Desc
	gauges       []*prometheus.GaugeVec
}

func (c haproxyRuntimeCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.availability
	for _, gauge := range c.gauges {
		gauge.Describe(ch)
	}
}

func (c haproxyRuntimeCollector) Collect(ch chan<- prometheus.Metric) {
	// A refresh replaces the gauges, so a scrape keeps its original values
	// even if the next refresh starts before Prometheus encodes them.
	c.exporter.mu.Lock()
	defer c.exporter.mu.Unlock()
	var available float64
	if c.exporter.haproxyStatsAvailable {
		available = 1
	}
	ch <- prometheus.MustNewConstMetric(c.availability, prometheus.GaugeValue, available)
	for _, gauge := range c.gauges {
		gauge.Collect(ch)
	}
}

// UpdateFromCertSummary atomically updates per-certificate days remaining,
// retaining the earliest expiry when multiple certificates share (domain, mode).
func (e *PrometheusExporter) UpdateFromCertSummary(summary config.CertificateSummaryResponse) {
	if e == nil {
		return
	}
	next := make(map[certMetricKey]float64, len(summary.Certificates))
	for i := range summary.Certificates {
		c := summary.Certificates[i]
		dom := strings.TrimSpace(c.PrimaryDomain)
		if dom == "" {
			dom = strings.TrimSpace(c.ID)
		}
		mode := strings.TrimSpace(c.Mode)
		if mode == "" {
			mode = "unknown"
		}
		if c.DaysRemaining == nil {
			continue
		}
		key := certMetricKey{domain: dom, mode: mode}
		days := float64(*c.DaysRemaining)
		if cur, ok := next[key]; !ok || days < cur {
			next[key] = days
		}
	}
	e.certDaysRemaining.set(next)
}

// UpdateFromAppStats atomically updates applications_total by security mode.
func (e *PrometheusExporter) UpdateFromAppStats(apps []config.Application) {
	if e == nil {
		return
	}
	counts := make(map[string]int)
	for i := range apps {
		m := strings.TrimSpace(apps[i].Security.Mode)
		if m == "" {
			m = "unknown"
		}
		counts[m]++
	}
	e.appsTotal.set(counts)
}

type certMetricKey struct {
	domain string
	mode   string
}

type certDaysCollector struct {
	mu   sync.Mutex
	desc *prometheus.Desc
	days map[certMetricKey]float64
}

func (c *certDaysCollector) set(next map[certMetricKey]float64) {
	c.mu.Lock()
	c.days = next
	c.mu.Unlock()
}

func (c *certDaysCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c *certDaysCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	days := c.days
	c.mu.Unlock()
	for k, v := range days {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, v, k.domain, k.mode)
	}
}

type appsTotalCollector struct {
	mu     sync.Mutex
	desc   *prometheus.Desc
	counts map[string]int
}

func (c *appsTotalCollector) set(next map[string]int) {
	c.mu.Lock()
	c.counts = next
	c.mu.Unlock()
}

func (c *appsTotalCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c *appsTotalCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	counts := c.counts
	c.mu.Unlock()
	for mode, n := range counts {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(n), mode)
	}
}

// SetCrowdSecDecisionSampleSize records a successful CrowdSec decisions sample.
func (e *PrometheusExporter) SetCrowdSecDecisionSampleSize(n int) {
	if e == nil {
		return
	}
	e.crowdSecDecisions.set(n, true)
}

// ClearCrowdSecDecisionSample marks the CrowdSec decision count as unavailable.
func (e *PrometheusExporter) ClearCrowdSecDecisionSample() {
	if e != nil {
		e.crowdSecDecisions.set(0, false)
	}
}

// CrowdSec sample size and availability are collected from the same snapshot.
type crowdSecDecisionCollector struct {
	mu               sync.Mutex
	size             int
	available        bool
	countDesc        *prometheus.Desc
	availabilityDesc *prometheus.Desc
}

func (c *crowdSecDecisionCollector) set(size int, available bool) {
	c.mu.Lock()
	c.size = size
	c.available = available
	c.mu.Unlock()
}

func (c *crowdSecDecisionCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.countDesc
	ch <- c.availabilityDesc
}

func (c *crowdSecDecisionCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	size, available := c.size, c.available
	c.mu.Unlock()

	var readiness float64
	if available {
		readiness = 1
		ch <- prometheus.MustNewConstMetric(c.countDesc, prometheus.GaugeValue, float64(size))
	}
	ch <- prometheus.MustNewConstMetric(c.availabilityDesc, prometheus.GaugeValue, readiness)
}

// SetIPBLEntries sets local vs external IPBL gauges (see metric help for semantics).
func (e *PrometheusExporter) SetIPBLEntries(localEnabledRows, externalEnabledFeeds int) {
	if e == nil {
		return
	}
	e.ipblEntries.WithLabelValues("local").Set(float64(localEnabledRows))
	e.ipblEntries.WithLabelValues("external").Set(float64(externalEnabledFeeds))
}
