package connector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostinger/hcdn-connector/internal/proto"
	"github.com/hostinger/hcdn-connector/internal/testedge"
	"github.com/hostinger/hcdn-connector/internal/testpki"
	"github.com/hostinger/hcdn-connector/pkg/creds"
	"github.com/hostinger/hcdn-connector/pkg/localguard"
)

func TestWhoamiQuick(t *testing.T) {
	ca := testpki.NewCA(t)
	edge := testedge.New(t, ca, "bnk", false)
	edge.SetQuickZone("hostingerpreview.dev")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := creds.NewQuick([]string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := creds.NewMemoryStore(c, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w, err := Whoami(context.Background(), WhoamiOptions{Credentials: s, Ports: []int{edge.Port()}, ServerCAFile: caFile})
	if err != nil {
		t.Fatal(err)
	}
	if w.Class != ClassQuick || w.TunnelID != c.TunnelID || w.Hostname != creds.QuickHostname(c.TunnelID, "hostingerpreview.dev") {
		t.Fatalf("whoami %+v", w)
	}
	if !w.ExpiresAt.Equal(c.Leaf.NotAfter) {
		t.Fatalf("expires_at %s, want %s", w.ExpiresAt, c.Leaf.NotAfter)
	}

	if _, err := Whoami(context.Background(), WhoamiOptions{}); err == nil {
		t.Fatal("Credentials is required")
	}
}

const quickZone = "hostingerpreview.dev"

type quickResult struct {
	expired bool
	err     error
}

type quickRun struct {
	edge   *testedge.Edge
	ready  chan QuickTunnel
	reach  chan QuickTunnel
	short  chan string
	pause  chan QuickPause
	done   chan quickResult
	cancel context.CancelFunc
}

// quickOpts points RunQuick at edge; o.URL "" gets a dead service.
func quickOpts(t *testing.T, ca *testpki.CA, port int, o QuickOptions) QuickOptions {
	t.Helper()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if o.URL == "" {
		o.URL = "http://127.0.0.1:1"
	}
	o.Bootstrap, o.Ports, o.ServerCAFile, o.Version = []string{"127.0.0.1"}, []int{port}, caFile, "hostinger-cli/test"
	return o
}

// startRunQuick runs RunQuick against a fake quick edge in the given owner
// mode; setup changes the edge before the connector dials.
func startRunQuick(t *testing.T, mode string, o QuickOptions, setup ...func(*testedge.Edge)) *quickRun {
	t.Helper()
	ca := testpki.NewCA(t)
	r := &quickRun{edge: testedge.New(t, ca, "bnk", false), ready: make(chan QuickTunnel, 1),
		reach: make(chan QuickTunnel, 1), short: make(chan string, 2), pause: make(chan QuickPause, 8), done: make(chan quickResult, 1)}
	r.edge.SetQuickZone(quickZone)
	r.edge.OwnerMode, r.edge.OwnerIssuer = mode, "wh-api-test"
	for _, f := range setup {
		f(r.edge)
	}
	o = quickOpts(t, ca, r.edge.Port(), o)
	o.OnReady = func(q QuickTunnel) { r.ready <- q }
	o.OnReachable = func(q QuickTunnel) { r.reach <- q }
	if o.OnShortURL != nil {
		o.OnShortURL = func(u string) { r.short <- u }
	}
	o.OnPause = func(p QuickPause) { r.pause <- p }
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		expired, err := RunQuick(ctx, o)
		r.done <- quickResult{expired, err}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case res := <-r.done:
			r.done <- res
		case <-time.After(20 * time.Second):
			t.Error("RunQuick did not return")
		}
	})
	return r
}

func (r *quickRun) wait(t *testing.T) quickResult {
	t.Helper()
	select {
	case res := <-r.done:
		r.done <- res // for the cleanup
		return res
	case <-time.After(20 * time.Second):
		t.Fatal("RunQuick did not return")
		return quickResult{}
	}
}

func (r *quickRun) waitReady(t *testing.T) QuickTunnel {
	t.Helper()
	select {
	case q := <-r.ready:
		return q
	case res := <-r.done:
		t.Fatalf("RunQuick returned before OnReady: %+v", res)
	case <-time.After(10 * time.Second):
		t.Fatal("no OnReady")
	}
	return QuickTunnel{}
}

func TestDefaultQuickBootstrap(t *testing.T) {
	b := DefaultQuickBootstrap()
	if len(b) != 1 || b[0] != "tunnel.hostinger.io" {
		t.Fatalf("%q", b)
	}
	b[0] = "changed"
	if DefaultQuickBootstrap()[0] != "tunnel.hostinger.io" {
		t.Fatal("DefaultQuickBootstrap must return a new slice")
	}
}

func TestRunQuickReadyAndCancel(t *testing.T) {
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "host="+r.Host) }))
	defer svc.Close()
	start := time.Now()
	r := startRunQuick(t, "", QuickOptions{URL: svc.URL, HostHeader: "localhost"})
	q := r.waitReady(t)
	if q.Hostname != creds.QuickHostname(q.TunnelID, quickZone) || q.URL != "https://"+q.Hostname {
		t.Fatalf("ready %+v", q)
	}
	if q.ExpiresAt.Before(start.Add(23*time.Hour)) || q.ExpiresAt.After(start.Add(24*time.Hour)) {
		t.Fatalf("expires_at %s", q.ExpiresAt)
	}
	if q.Owner.Mode != "" || q.Owner.Absent != OwnerAbsentNotRequested || q.Owner.Linked() {
		t.Fatalf("owner %+v", q.Owner)
	}
	s := r.edge.WaitSession(t)
	if s.HelloErr != nil {
		t.Fatalf("hello: %v", s.HelloErr)
	}
	if v := s.Hello.Header.Get(proto.HdrOwnerAbsent); v != OwnerAbsentNotRequested {
		t.Fatalf("hcdn-owner-absent %q", v)
	}
	res := s.Get(t, q.Hostname, "/")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "host=localhost" {
		t.Fatalf("got %d %q", res.StatusCode, body)
	}
	if v := s.Hello.Header.Get(proto.HdrConnVersion); v != "hostinger-cli/test" {
		t.Fatalf("hello version %q", v)
	}
	if h := r.edge.WhoamiHeaders(); len(h) != 1 || h[0].Get("User-Agent") != "hcdn-connector/hostinger-cli/test" {
		t.Fatalf("whoami headers %v", h)
	}
	r.cancel()
	if got := r.wait(t); got.expired || got.err != nil {
		t.Fatalf("cancel: %+v", got)
	}
}

func TestRunQuickOwner(t *testing.T) {
	ticket := loadOwnerVectors(t).Valid[0].Ticket
	t.Run("linked", func(t *testing.T) {
		r := startRunQuick(t, OwnerModeLog, QuickOptions{Owner: func(context.Context, string, time.Time) (string, error) {
			return ticket, nil
		}})
		q := r.waitReady(t)
		if !q.Owner.Linked() || q.Owner.Ticket != ticket || q.Owner.ClientID != "123456" || q.Owner.Mode != OwnerModeLog {
			t.Fatalf("owner %+v", q.Owner)
		}
		if s := r.edge.WaitSession(t); s.HelloErr != nil || s.Hello.Header.Get(proto.HdrOwnerTicket) != ticket {
			t.Fatalf("hello: %v %v", s.HelloErr, s.Hello.Header)
		}
	})
	t.Run("not linked", func(t *testing.T) {
		r := startRunQuick(t, OwnerModeLog, QuickOptions{})
		q := r.waitReady(t)
		if q.Owner.Linked() || q.Owner.Absent != OwnerAbsentUnsupported || q.Owner.Mode != OwnerModeLog {
			t.Fatalf("owner %+v", q.Owner)
		}
	})
	t.Run("require without ticket", func(t *testing.T) {
		r := startRunQuick(t, OwnerModeRequire, QuickOptions{})
		res := r.wait(t)
		var qe *QuickError
		var ee *ExitError
		if !errors.Is(res.err, ErrOwnerRequired) || !errors.As(res.err, &qe) || qe.Kind != ErrOwnerRequired ||
			qe.Owner.Absent != OwnerAbsentUnsupported || errors.As(res.err, &ee) || res.expired {
			t.Fatalf("%+v", res)
		}
		if len(r.ready) != 0 || r.edge.Dials.Load() != 0 {
			t.Fatalf("no OnReady and no session: ready %d dials %d", len(r.ready), r.edge.Dials.Load())
		}
	})
}

func TestRunQuickGoaway(t *testing.T) {
	for _, tc := range []struct {
		reason string
		kind   error
		code   int
	}{
		{proto.ReasonRevoked, ErrTakenDown, 78},
		{proto.ReasonUnknownSerial, ErrCertRejected, 78},
		{proto.ReasonOwnerRequired, ErrOwnerRequired, 77},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			r := startRunQuick(t, "", QuickOptions{})
			r.waitReady(t)
			s := r.edge.WaitSession(t)
			if s.HelloErr != nil {
				t.Fatal(s.HelloErr)
			}
			s.Goaway(t, tc.reason, 0)
			res := r.wait(t)
			var qe *QuickError
			var ee *ExitError
			if !errors.As(res.err, &qe) || qe.Kind != tc.kind || !errors.Is(res.err, tc.kind) ||
				!errors.As(res.err, &ee) || ee.Code != tc.code || ee.Reason != tc.reason {
				t.Fatalf("%+v", res)
			}
			for _, other := range []error{ErrTakenDown, ErrCertRejected, ErrOwnerRequired} {
				if other != tc.kind && errors.Is(res.err, other) {
					t.Fatalf("%v must not match %v", res.err, other)
				}
			}
		})
	}
}

func TestRunQuickExpires(t *testing.T) {
	prev := quickStopAt
	quickStopAt = func(time.Time) time.Time { return time.Now().Add(2 * time.Second) }
	t.Cleanup(func() { quickStopAt = prev })
	r := startRunQuick(t, "", QuickOptions{})
	r.waitReady(t)
	if res := r.wait(t); !res.expired || res.err != nil {
		t.Fatalf("expiry: %+v", res)
	}
}

func TestRunQuickCapExceeded(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{})
	r.waitReady(t)
	s := r.edge.WaitSession(t)
	if s.HelloErr != nil {
		t.Fatal(s.HelloErr)
	}
	s.Goaway(t, proto.ReasonCapExceeded, 30)
	select {
	case p := <-r.pause:
		if p.Reason != PauseCapExceeded || time.Until(p.RetryAt) < 20*time.Second || time.Until(p.RetryAt) > 31*time.Second {
			t.Fatalf("pause %+v", p)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no OnPause")
	}
	time.Sleep(1500 * time.Millisecond) // one more tick: the same pause is not reported again
	if len(r.pause) != 0 {
		t.Fatalf("pause reported twice: %d more", len(r.pause))
	}
	r.cancel()
	if res := r.wait(t); res.expired || res.err != nil {
		t.Fatalf("cancel: %+v", res)
	}
}

func TestRunQuickStartErrors(t *testing.T) {
	ca := testpki.NewCA(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, err = RunQuick(context.Background(), quickOpts(t, ca, closedPort, QuickOptions{}))
	if !errors.Is(err, ErrEdgeUnreachable) {
		t.Fatalf("closed port: %v", err)
	}
	var op *net.OpError
	if !errors.As(err, &op) || !strings.Contains(err.Error(), ErrEdgeUnreachable.Error()) {
		t.Fatalf("the dial error must stay reachable: %v", err)
	}

	// No QuickZone: like tunneld < 0.3.0, the handshake refuses the self-signed leaf.
	edge := testedge.New(t, ca, "bnk", false)
	if _, err := RunQuick(context.Background(), quickOpts(t, ca, edge.Port(), QuickOptions{})); !errors.Is(err, ErrQuickRefused) {
		t.Fatalf("no quick zone: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if expired, err := RunQuick(ctx, quickOpts(t, ca, closedPort, QuickOptions{})); expired || err != nil {
		t.Fatalf("cancelled before whoami: %v %v", expired, err)
	}

	var qe *QuickError
	if _, err := RunQuick(context.Background(), QuickOptions{}); err == nil || errors.As(err, &qe) {
		t.Fatalf("URL is required: %v", err)
	}
}

func TestQuickErrorText(t *testing.T) {
	cause := errors.New("dial tcp 127.0.0.1:1: connection refused")
	if got := (&QuickError{Kind: ErrEdgeUnreachable, Err: cause}).Error(); got != ErrEdgeUnreachable.Error()+": "+cause.Error() {
		t.Fatal(got)
	}
	wrapped := errors.Join(ErrOwnerRequired)
	if got := (&QuickError{Kind: ErrOwnerRequired, Err: wrapped}).Error(); got != ErrOwnerRequired.Error() {
		t.Fatalf("no repeated prefix: %q", got)
	}
	if got := (&QuickError{Kind: ErrTakenDown}).Error(); got != ErrTakenDown.Error() {
		t.Fatal(got)
	}
}

// A URL that reaches a sensitive local port is refused before any edge call:
// the edge port is closed, so reaching it would be ErrEdgeUnreachable.
func TestRunQuickRefusesBlockedLocalPorts(t *testing.T) {
	ca := testpki.NewCA(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	for _, u := range []string{"http://0:22", "http://127.1:9229", "http://0x7f000001:6379", "http://[::ffff:127.0.0.1]:3306", "http://localhost.:6060"} {
		_, err := RunQuick(context.Background(), quickOpts(t, ca, closedPort, QuickOptions{URL: u}))
		var be *localguard.BlockedError
		if !errors.As(err, &be) || !errors.Is(err, localguard.ErrBlocked) {
			t.Errorf("%s: err = %v, want a *localguard.BlockedError", u, err)
		}
	}
	// Jupyter's port is warn only: the run goes on to the edge.
	if _, err := RunQuick(context.Background(), quickOpts(t, ca, closedPort, QuickOptions{URL: "http://localhost:8888"})); !errors.Is(err, ErrEdgeUnreachable) {
		t.Errorf("8888: err = %v, want the edge dial", err)
	}
}

// A name that resolves to loopback is refused too. localtest.me needs DNS.
func TestRunQuickRefusesALoopbackName(t *testing.T) {
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", "localtest.me")
	if err != nil || len(ips) == 0 || !ips[0].IsLoopback() {
		t.Skipf("localtest.me does not resolve to loopback here: %v %v", ips, err)
	}
	_, err = RunQuick(context.Background(), QuickOptions{URL: "http://localtest.me:6379", Bootstrap: []string{"127.0.0.1"}, Ports: []int{1}})
	if !errors.Is(err, localguard.ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
}

// expectNoReady fails when OnReady runs within d.
func (r *quickRun) expectNoReady(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case q := <-r.ready:
		t.Fatalf("OnReady too early: %+v", q)
	case res := <-r.done:
		t.Fatalf("RunQuick returned: %+v", res)
	case <-time.After(d):
	}
}

func withFeatures(f string) func(*testedge.Edge) {
	return func(e *testedge.Edge) { e.EdgeFeatures = f }
}

func withHelloGate(gate chan struct{}) func(*testedge.Edge) {
	return func(e *testedge.Edge) { e.SetHelloGate(gate) }
}

func withNoHello(e *testedge.Edge) { e.NoHello = true }

func TestRunQuickReadyWaitsForHello(t *testing.T) {
	gate := make(chan struct{})
	r := startRunQuick(t, "", QuickOptions{}, withHelloGate(gate))
	r.expectNoReady(t, 500*time.Millisecond)
	if r.edge.Dials.Load() == 0 {
		t.Fatal("no session dialed")
	}
	released := time.Now()
	close(gate)
	q := r.waitReady(t)
	if !q.Reachable || q.Scope != ScopeSession || q.Pop != "bnk" {
		t.Fatalf("ready %+v", q)
	}
	if time.Since(released) > 5*time.Second {
		t.Fatal("OnReady long after the hello")
	}
}

func TestRunQuickVisiblePop(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{VisibleWait: 10 * time.Second}, withFeatures("ws, Visible"))
	s := r.edge.WaitSession(t)
	if s.HelloErr != nil {
		t.Fatal(s.HelloErr)
	}
	r.expectNoReady(t, 200*time.Millisecond)
	if code := s.Visible(t, ScopePop); code != http.StatusNoContent {
		t.Fatalf("visible status %d", code)
	}
	q := r.waitReady(t)
	if !q.Reachable || q.Scope != ScopePop || q.Pop != "bnk" {
		t.Fatalf("ready %+v", q)
	}
}

func TestRunQuickVisibleWaitRunsOut(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{VisibleWait: 400 * time.Millisecond}, withFeatures("visible"))
	s := r.edge.WaitSession(t)
	if s.HelloErr != nil {
		t.Fatal(s.HelloErr)
	}
	helloAt := time.Now()
	q := r.waitReady(t)
	if !q.Reachable || q.Scope != ScopeSession {
		t.Fatalf("ready %+v", q)
	}
	if d := time.Since(helloAt); d < 300*time.Millisecond {
		t.Fatalf("OnReady %s after the hello, before VisibleWait", d)
	}
}

func TestRunQuickEdgeWithoutVisible(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{VisibleWait: 10 * time.Second})
	s := r.edge.WaitSession(t)
	if s.HelloErr != nil {
		t.Fatal(s.HelloErr)
	}
	helloAt := time.Now()
	q := r.waitReady(t)
	if !q.Reachable || q.Scope != ScopeSession || q.Pop != "bnk" {
		t.Fatalf("ready %+v", q)
	}
	if d := time.Since(helloAt); d > 3*time.Second {
		t.Fatalf("OnReady waited %s for an edge without the feature", d)
	}
}

func TestRunQuickReadyTimeoutThenReachable(t *testing.T) {
	gate := make(chan struct{})
	r := startRunQuick(t, "", QuickOptions{ReadyTimeout: 300 * time.Millisecond}, withHelloGate(gate))
	q := r.waitReady(t)
	if q.Reachable || q.Scope != "" || q.Pop != "" || q.URL == "" {
		t.Fatalf("ready %+v", q)
	}
	select {
	case q := <-r.reach:
		t.Fatalf("OnReachable before any hello: %+v", q)
	case <-time.After(200 * time.Millisecond):
	}
	close(gate)
	select {
	case q := <-r.reach:
		if !q.Reachable || q.Scope != ScopeSession || q.URL == "" {
			t.Fatalf("reachable %+v", q)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no OnReachable")
	}
	select {
	case q := <-r.ready:
		t.Fatalf("OnReady twice: %+v", q)
	default:
	}
}

func TestRunQuickLegacyEarlyReady(t *testing.T) {
	gate := make(chan struct{})
	r := startRunQuick(t, "", QuickOptions{ReadyTimeout: -1}, withHelloGate(gate))
	if q := r.waitReady(t); q.Reachable {
		t.Fatalf("ready %+v", q)
	}
	close(gate)
	select {
	case q := <-r.reach:
		if !q.Reachable || q.Scope != ScopeSession {
			t.Fatalf("reachable %+v", q)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no OnReachable")
	}
}

// The hint ends the error log line: neutral when the run sends an owner
// ticket, so an owner could have stopped it, and a takedown without one. The
// error carries the owner link, so a caller can tell the two apart before any
// OnReady.
func TestRunQuickRevokedBeforeReady(t *testing.T) {
	ticket := loadOwnerVectors(t).Valid[0].Ticket
	for _, tc := range []struct {
		name, mode string
		owner      OwnerTicketFunc
		wantTicket string
		hint, not  string
	}{
		{"no ticket", "", nil, "", "This tunnel was taken down.", "Preview"},
		{"ticket", OwnerModeLog, func(context.Context, string, time.Time) (string, error) { return ticket, nil },
			ticket, "This Preview was stopped; run the command again for a new link.", "taken down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs syncBuf
			r := startRunQuick(t, tc.mode, QuickOptions{Owner: tc.owner, Logger: slog.New(slog.NewTextHandler(&logs, nil))}, withNoHello)
			s := r.edge.WaitSession(t)
			s.Goaway(t, proto.ReasonRevoked, 0)
			res := r.wait(t)
			var ee *ExitError
			var qe *QuickError
			if !errors.Is(res.err, ErrTakenDown) || !errors.As(res.err, &ee) || ee.Code != 78 || res.expired || !errors.As(res.err, &qe) {
				t.Fatalf("%+v", res)
			}
			if qe.Owner.Ticket != tc.wantTicket || qe.Owner.Mode != tc.mode {
				t.Fatalf("owner %+v", qe.Owner)
			}
			if len(r.ready) != 0 || len(r.reach) != 0 {
				t.Fatal("OnReady after a revoked run")
			}
			if l := logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, tc.hint) || strings.Contains(l, tc.not) {
				t.Fatalf("log %q", l)
			}
		})
	}
}

func TestRunQuickPauseBeforeReady(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{ReadyTimeout: 4 * time.Second}, withNoHello)
	s := r.edge.WaitSession(t)
	s.Goaway(t, proto.ReasonCapExceeded, 30)
	select {
	case p := <-r.pause:
		if p.Reason != PauseCapExceeded {
			t.Fatalf("pause %+v", p)
		}
	case q := <-r.ready:
		t.Fatalf("OnReady before OnPause: %+v", q)
	case <-time.After(10 * time.Second):
		t.Fatal("no OnPause")
	}
	if q := r.waitReady(t); q.Reachable {
		t.Fatalf("ready %+v", q)
	}
	r.cancel()
	if res := r.wait(t); res.expired || res.err != nil {
		t.Fatalf("cancel: %+v", res)
	}
}

func TestRunQuickLifetime(t *testing.T) {
	start := time.Now()
	r := startRunQuick(t, "", QuickOptions{Lifetime: 3 * 24 * time.Hour})
	q := r.waitReady(t)
	want := start.Add(3*24*time.Hour - 5*time.Minute)
	if q.ExpiresAt.Before(want.Add(-time.Minute)) || q.ExpiresAt.After(want.Add(time.Minute)) {
		t.Fatalf("expires_at %s, want about %s", q.ExpiresAt, want)
	}
	r.cancel()
	if got := r.wait(t); got.expired || got.err != nil {
		t.Fatalf("cancel: %+v", got)
	}
}

// An edge that allows 24 h refuses a longer certificate in the handshake;
// a second whoami with the default lifetime tells that refusal apart.
func TestRunQuickLifetimeRefused(t *testing.T) {
	ca := testpki.NewCA(t)
	edge := testedge.New(t, ca, "bnk", false)
	edge.SetQuickZone(quickZone)
	edge.QuickMaxLifetime = creds.DefaultQuickLifetime
	_, err := RunQuick(context.Background(), quickOpts(t, ca, edge.Port(), QuickOptions{Lifetime: 48 * time.Hour}))
	var qe *QuickError
	if !errors.Is(err, ErrLifetimeRefused) || !errors.As(err, &qe) || qe.Err == nil {
		t.Fatalf("48 h against a 24 h edge: %v", err)
	}

	// The default lifetime is never probed: a refusal stays ErrQuickRefused.
	noQuick := testedge.New(t, ca, "bnk", false)
	if _, err := RunQuick(context.Background(), quickOpts(t, ca, noQuick.Port(), QuickOptions{Lifetime: 48 * time.Hour})); !errors.Is(err, ErrQuickRefused) {
		t.Fatalf("an edge without quick tunnels: %v", err)
	}
}

func TestRunQuickMLDSA(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{KeyType: creds.KeyMLDSA65})
	if q := r.waitReady(t); !q.Reachable || q.Hostname == "" {
		t.Fatalf("ready %+v", q)
	}
	r.cancel()
	if got := r.wait(t); got.expired || got.err != nil {
		t.Fatalf("cancel: %+v", got)
	}
}

// An edge without ML-DSA support refuses the key, and a lifetime over the
// default does not get the blame.
func TestRunQuickMLDSARefused(t *testing.T) {
	ca := testpki.NewCA(t)
	edge := testedge.New(t, ca, "bnk", false)
	edge.SetQuickZone(quickZone)
	edge.QuickP256Only = true
	for _, d := range []time.Duration{0, 48 * time.Hour} {
		_, err := RunQuick(context.Background(), quickOpts(t, ca, edge.Port(), QuickOptions{KeyType: creds.KeyMLDSA65, Lifetime: d}))
		if !errors.Is(err, ErrQuickRefused) {
			t.Errorf("lifetime %s: %v, want ErrQuickRefused", d, err)
		}
	}
}

func TestRunQuickLifetimeOutOfRange(t *testing.T) {
	for _, d := range []time.Duration{500 * time.Millisecond, time.Minute, creds.MaxQuickLifetime + time.Second, -time.Hour} {
		_, err := RunQuick(context.Background(), QuickOptions{URL: "http://127.0.0.1:1", Lifetime: d, Bootstrap: []string{"127.0.0.1"}})
		var qe *QuickError
		if err == nil || errors.As(err, &qe) || !strings.Contains(err.Error(), "QuickOptions.Lifetime") {
			t.Errorf("lifetime %s: %v", d, err)
		}
	}
	// A bad bootstrap entry with a valid lifetime is not blamed on Lifetime.
	_, err := RunQuick(context.Background(), QuickOptions{URL: "http://127.0.0.1:1", Lifetime: 48 * time.Hour, Bootstrap: []string{"not a host"}})
	if err == nil || strings.Contains(err.Error(), "Lifetime") || !strings.Contains(err.Error(), "bootstrap") {
		t.Errorf("bad bootstrap: %v", err)
	}
}

func TestRunQuickCommand(t *testing.T) {
	const meta = `{"k":"v"}`
	got := make(chan Command, 4)
	r := startRunQuick(t, "", QuickOptions{AppMeta: meta, OnCommand: func(_ context.Context, c Command) error {
		got <- c
		if string(c.Body) == "again" {
			return fmt.Errorf("handler: %w", &CommandError{Status: 409, Code: "busy"})
		}
		return nil
	}})
	r.waitReady(t)
	s := r.edge.WaitSession(t)
	if s.HelloErr != nil || s.Hello.Header.Get(proto.HdrFeatures) != proto.Features+","+proto.FeatureCommand ||
		s.Hello.Header.Get(proto.HdrAppMeta) != meta {
		t.Fatalf("hello: %v %v", s.HelloErr, s.Hello.Header)
	}
	if res := s.Command(t, []byte("aaa.bbb.ccc")); res.StatusCode != 202 {
		t.Fatalf("accepted: %d", res.StatusCode)
	}
	if c := <-got; string(c.Body) != "aaa.bbb.ccc" || c.Pop != "bnk" || c.EdgeNode != "bnk-edge1" {
		t.Fatalf("command %+v", c)
	}
	if res := s.Command(t, []byte("again")); res.StatusCode != 409 || res.Header.Get(proto.HdrError) != "busy" {
		t.Fatalf("refused: %d %v", res.StatusCode, res.Header)
	}
}

func TestRunQuickWithoutCommand(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{})
	r.waitReady(t)
	s := r.edge.WaitSession(t)
	if s.Hello.Header.Get(proto.HdrFeatures) != proto.Features {
		t.Fatalf("features %q", s.Hello.Header.Get(proto.HdrFeatures))
	}
	if _, ok := s.Hello.Header[proto.HdrAppMeta]; ok {
		t.Fatal("hcdn-app-meta without AppMeta")
	}
	if res := s.Command(t, []byte("x")); res.StatusCode != 404 {
		t.Fatalf("command without a handler: %d", res.StatusCode)
	}
}

func TestRunQuickAppMetaInvalid(t *testing.T) {
	for _, m := range []string{"café", "a\tb", "a\x7f", " {}", "{} ", strings.Repeat("a", MaxAppMetaBytes+1)} {
		_, err := RunQuick(context.Background(), QuickOptions{URL: "http://127.0.0.1:1", AppMeta: m, Bootstrap: []string{"127.0.0.1"}})
		var qe *QuickError
		if err == nil || errors.As(err, &qe) || !strings.Contains(err.Error(), "QuickOptions.AppMeta") {
			t.Errorf("AppMeta %q: %v", m, err)
		}
	}
}

func (r *quickRun) expectNoShortURL(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case u := <-r.short:
		t.Fatalf("OnShortURL %q", u)
	case <-time.After(d):
	}
}

func (r *quickRun) waitShortURL(t *testing.T) string {
	t.Helper()
	select {
	case u := <-r.short:
		return u
	case <-time.After(5 * time.Second):
		t.Fatal("no OnShortURL")
		return ""
	}
}

// shortSessions waits for both sessions of the PoP.
func shortSessions(t *testing.T, r *quickRun) (*testedge.Session, *testedge.Session) {
	t.Helper()
	s1, s2 := r.edge.WaitSession(t), r.edge.WaitSession(t)
	if s1.HelloErr != nil || s2.HelloErr != nil {
		t.Fatal(s1.HelloErr, s2.HelloErr)
	}
	return s1, s2
}

const testShortURL = "https://p.example.com/ABCD1234"

// askShort sets OnShortURL; startRunQuick replaces it with its recorder.
func askShort(o QuickOptions) QuickOptions {
	o.OnShortURL = func(string) {}
	if o.VisibleWait == 0 {
		o.VisibleWait = 10 * time.Second
	}
	return o
}

func shortenWait(t *testing.T, d time.Duration) {
	old := quickShortURLWait
	quickShortURLWait = d
	t.Cleanup(func() { quickShortURLWait = old })
}

func TestRunQuickShortURLWithTheReach(t *testing.T) {
	r := startRunQuick(t, "", askShort(QuickOptions{}), withFeatures("visible"))
	s1, _ := shortSessions(t, r)
	if f := s1.Hello.Header.Get(proto.HdrFeatures); f != proto.Features+","+proto.FeatureShort {
		t.Fatalf("features %q", f)
	}
	if code := s1.VisibleShort(t, ScopePop, testShortURL); code != http.StatusNoContent {
		t.Fatalf("visible %d", code)
	}
	if q := r.waitReady(t); !q.Reachable || q.Scope != ScopePop {
		t.Fatalf("ready %+v", q)
	}
	if u := r.waitShortURL(t); u != testShortURL {
		t.Fatalf("OnShortURL %q", u)
	}
	r.expectNoShortURL(t, 300*time.Millisecond)
}

func TestRunQuickShortURLLater(t *testing.T) {
	shortenWait(t, 5*time.Second)
	r := startRunQuick(t, "", askShort(QuickOptions{}), withFeatures("visible"))
	s1, s2 := shortSessions(t, r)
	s1.Visible(t, ScopeNode)
	if q := r.waitReady(t); !q.Reachable || q.Scope != ScopeNode {
		t.Fatalf("ready %+v", q)
	}
	r.expectNoShortURL(t, 100*time.Millisecond)
	s2.VisibleShort(t, ScopePop, testShortURL)
	if u := r.waitShortURL(t); u != testShortURL {
		t.Fatalf("OnShortURL %q", u)
	}
	r.expectNoShortURL(t, 200*time.Millisecond)
}

func TestRunQuickShortURLTooLate(t *testing.T) {
	shortenWait(t, 200*time.Millisecond)
	r := startRunQuick(t, "", askShort(QuickOptions{}), withFeatures("visible"))
	s1, s2 := shortSessions(t, r)
	s1.Visible(t, ScopePop)
	r.waitReady(t)
	time.Sleep(400 * time.Millisecond)
	s2.VisibleShort(t, ScopePop, testShortURL)
	r.expectNoShortURL(t, 300*time.Millisecond)
}

func TestRunQuickShortURLAfterOnReachable(t *testing.T) {
	r := startRunQuick(t, "", askShort(QuickOptions{ReadyTimeout: -1}), withFeatures("visible"))
	if q := r.waitReady(t); q.Reachable {
		t.Fatalf("early ready %+v", q)
	}
	s1, _ := shortSessions(t, r)
	s1.VisibleShort(t, ScopePop, testShortURL)
	select {
	case q := <-r.reach:
		if !q.Reachable {
			t.Fatalf("reachable %+v", q)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no OnReachable")
	}
	if u := r.waitShortURL(t); u != testShortURL {
		t.Fatalf("OnShortURL %q", u)
	}
}

// Without OnShortURL the hello asks for nothing, and a link the edge sends
// anyway changes nothing (h2srv ignores it: TestVisibleShortURL).
func TestRunQuickWithoutOnShortURL(t *testing.T) {
	r := startRunQuick(t, "", QuickOptions{VisibleWait: 10 * time.Second}, withFeatures("visible"))
	s1, s2 := shortSessions(t, r)
	for _, s := range []*testedge.Session{s1, s2} {
		if f := s.Hello.Header.Get(proto.HdrFeatures); f != proto.Features {
			t.Fatalf("features %q", f)
		}
	}
	s1.VisibleShort(t, ScopePop, testShortURL)
	if q := r.waitReady(t); !q.Reachable || q.Scope != ScopePop {
		t.Fatalf("ready %+v", q)
	}
}

func TestRunQuickShortURLEdgeWithoutVisible(t *testing.T) {
	shortenWait(t, 300*time.Millisecond)
	r := startRunQuick(t, "", askShort(QuickOptions{}))
	if q := r.waitReady(t); !q.Reachable || q.Scope != ScopeSession {
		t.Fatalf("ready %+v", q)
	}
	r.expectNoShortURL(t, 600*time.Millisecond)
}
