package gate

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Each client has its own lines a minute, and each code its own of those: a flood hides neither
// another client's refusals nor the client's own other ones, and is told by name.
func TestRefusedLinesAreLimited(t *testing.T) {
	l := newRefusedLimiter(refusedLinesPerClient)
	minute := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	jane, kim := refusedClient{scope: "jane"}, refusedClient{scope: "kim"}

	allowed := func(who refusedClient, code Code, times int) int {
		n := 0

		for range times {
			if ok, _ := l.allow(who, code, minute); ok {
				n++
			}
		}

		return n
	}

	if n := allowed(jane, CodeNotFound, 1000); n != 10 {
		t.Errorf("one code: %d", n)
	}

	if n := allowed(jane, CodeHostAccess, 1); n != 1 {
		t.Error("another code of the same client's is hidden")
	}

	for i := range 20 {
		allowed(jane, Code(fmt.Sprint("code-", i)), 10)
	}

	if n := l.clients[jane].logged; n != refusedLinesPerClient {
		t.Errorf("one client: %d", n)
	}

	if n := allowed(kim, CodeNotFound, 11); n != 10 {
		t.Errorf("another client: %d", n)
	}

	// The next minute starts anew, and tells who dropped how many
	ok, before := l.allow(kim, CodeNotFound, minute.Add(time.Minute))
	if want := []droppedLines{{jane, 990 + 200 - 49}, {kim, 1}}; !ok || fmt.Sprint(before) != fmt.Sprint(want) {
		t.Errorf("the next minute: %v %v, want %v", ok, before, want)
	}

	if again := l.flush(minute.Add(time.Minute)); again != nil {
		t.Errorf("told in the same minute: %v", again)
	}
}

// All clients together have a bound, and so has the table of them.
func TestRefusedLinesAreLimitedInAll(t *testing.T) {
	l := newRefusedLimiter(refusedLinesPerClient)
	minute := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	logged := 0

	for i := range authSources + 5 {
		if ok, _ := l.allow(refusedClient{listener: "x", source: fmt.Sprint(i)}, CodeAuthRejected, minute); ok {
			logged++
		}
	}

	if logged != authLinesGlobal || len(l.clients) != authSources {
		t.Errorf("%d logged of %d clients", logged, len(l.clients))
	}

	told := l.flush(minute.Add(time.Hour))
	if len(told) != refusedReports+1 {
		t.Fatalf("%d reports", len(told))
	}

	sum := 0
	for _, d := range told {
		sum += d.n
	}

	if sum != authSources+5-authLinesGlobal || told[refusedReports].refusedClient != (refusedClient{}) {
		t.Errorf("%d told, the last %+v", sum, told[refusedReports])
	}

	if l.flush(minute.Add(time.Hour)) != nil {
		t.Error("told twice")
	}
}

// inOneMinute does what's counted within a minute of the clock, from the start again if the minute
// turned meanwhile: the limits on log lines begin anew with each.
func inOneMinute(do func()) {
	for {
		minute := time.Now().Truncate(time.Minute)
		do()

		if time.Now().Truncate(time.Minute).Equal(minute) {
			return
		}
	}
}

// A scope refused for anything is logged within its limits, by its name; the client past its scope's
// limits doesn't use them up.
func TestAScopesRefusalsDontFloodTheLog(t *testing.T) {
	d := startDocker(t)

	var (
		g   *Gate
		log *bytes.Buffer
	)

	inOneMinute(func() {
		var addr string

		addr, g, _ = limitedGate(t, d, "{}", MaxConnections)
		log = &bytes.Buffer{}
		g.log = slog.New(slog.NewJSONHandler(log, nil))
		p := dial(t, addr)

		for range 25 {
			p.start("DELETE /v1.56/containers/blog-web-1", janesCredentials, "")

			if status, _, _ := p.answer(); status != 404 {
				t.Fatalf("%d", status)
			}
		}

		p.start("POST /v1.56/swarm/init", janesCredentials, "")
		p.answer()
	})

	if n := strings.Count(log.String(), `"msg":"refused"`); n != 11 || strings.Count(log.String(), `"scope":"jane"`) != 11 {
		t.Errorf("%d lines:\n%s", n, log.String())
	}

	var metrics strings.Builder
	_ = g.metrics.Write(&metrics)

	if !strings.Contains(metrics.String(), "yorvogate_limit_log_dropped_total 15\n") {
		t.Error("the metrics don't count the dropped lines")
	}

	log.Reset()
	logDropped(g.log, g.metrics.refusedLog.flush(time.Now().Add(time.Minute)))

	if !strings.Contains(log.String(), `"msg":"refused lines dropped","log_version":1,"dropped":15,"scope":"jane"`) {
		t.Errorf("%s", log.String())
	}
}

// A scope past its limits is refused by the thousand: those lines have limits of their own, and take
// none of its others'.
func TestAScopePastItsLimitsHasLinesApart(t *testing.T) {
	m, jane, now := NewMetrics(false), refusedClient{scope: "jane"}, time.Now()

	logged := map[Code]int{}

	for range 100 {
		for _, code := range []Code{CodeScopeRequests, CodeScopeConnections, CodeNotFound, CodeMount, CodeNetwork, CodeLimit, CodeExec, CodeImage} {
			if ok, _ := m.refusedLogged(jane, code, now); ok {
				logged[code]++
			}
		}
	}

	if past := logged[CodeScopeRequests] + logged[CodeScopeConnections]; past != 2*refusedLinesPerCode {
		t.Errorf("past its limits: %d", past)
	}

	delete(logged, CodeScopeRequests)
	delete(logged, CodeScopeConnections)

	for code, n := range logged {
		if n != refusedLinesPerCode {
			t.Errorf("%s: %d", code, n)
		}
	}
}

// However many clients that are no scope are refused, a scope's own refusals are logged.
func TestStrangersDontHideAScopesLines(t *testing.T) {
	codes := []Code{CodeAuthRejected, CodeListenerDenies, CodeUnknownEndpoint, CodeInvalidRoute}

	for what, sources := range map[string]int{"the lines used up": 60, "the table full": authSources + 1} {
		m, now := NewMetrics(false), time.Now()

		for i := range sources {
			for _, code := range codes {
				for range refusedLinesPerCode {
					m.refusedLogged(refusedClient{listener: "x", source: fmt.Sprint(i)}, code, now)
				}
			}
		}

		if ok, _ := m.refusedLogged(refusedClient{listener: "x", source: "another"}, CodeAuthRejected, now); ok {
			t.Errorf("%s: another stranger's line is still logged, so this proves nothing", what)
		}

		if ok, _ := m.refusedLogged(refusedClient{scope: "jane"}, CodeMount, now); !ok {
			t.Errorf("%s: jane's first refusal isn't logged", what)
		}
	}
}

// What each limiter dropped is told when no line comes after.
func TestDroppedLinesAreToldWithoutAnother(t *testing.T) {
	m, before := NewMetrics(false), time.Now().Add(-2*time.Minute)

	for range refusedLinesPerCode + 1 {
		m.refusedLogged(refusedClient{scope: "jane"}, CodeMount, before)
		m.refusedLogged(refusedClient{scope: "kim"}, CodeScopeRequests, before)
		m.refusedLogged(refusedClient{listener: "x", source: "10.0.0.1"}, CodeAuthRejected, before)
	}

	var log bytes.Buffer

	m.FlushAuthLog(slog.New(slog.NewJSONHandler(&log, nil)))

	for _, want := range []string{`"dropped":1,"scope":"jane"`, `"dropped":1,"scope":"kim"`, `"dropped":1,"listener":"x","source":"10.0.0.1"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("not told: %s\n%s", want, log.String())
		}
	}
}
