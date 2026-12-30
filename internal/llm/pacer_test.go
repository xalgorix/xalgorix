package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

var errPaceRefused = errors.New(`API returned 429: {"error":{"message":"rate limit exceeded"}}`)

type paceClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *paceClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *paceClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestPacer() (*pacer, *paceClock) {
	clock := &paceClock{t: time.Unix(1_700_000_000, 0)}
	return &pacer{now: clock.now}, clock
}

func (p *pacer) mustAcquire(t *testing.T) func(error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done, err := p.acquire(ctx, false, nil)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	return done
}

func (p *pacer) limitNow() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.limit
}

func (p *pacer) queued() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.queue)
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestPacerLeavesHealthyProvidersAlone(t *testing.T) {
	p, _ := newTestPacer()
	for range 20 {
		var burst []func(error)
		for range 30 {
			burst = append(burst, p.mustAcquire(t))
		}
		for i, done := range burst {
			if i%10 == 0 { // the occasional overload every provider has
				done(errPaceRefused)
				continue
			}
			done(nil)
		}
	}
	if p.limitNow() != 0 {
		t.Fatalf("limit = %d for a provider that accepts 90%% of requests, want none", p.limitNow())
	}
}

func TestPacerIgnoresFailuresThatAreNotRefusals(t *testing.T) {
	p, _ := newTestPacer()
	for range 40 {
		p.mustAcquire(t)(errors.New("API returned 500: internal error"))
		p.mustAcquire(t)(context.Canceled)
	}
	if p.limitNow() != 0 {
		t.Fatalf("limit = %d after unrelated failures, want none", p.limitNow())
	}
}

func TestPacerCountsOneBurstOnce(t *testing.T) {
	p, _ := newTestPacer()
	var burst []func(error)
	for range 16 {
		burst = append(burst, p.mustAcquire(t))
	}
	for _, done := range burst {
		done(errPaceRefused)
	}
	if got := p.limitNow(); got != 8 {
		t.Fatalf("limit = %d after one burst of 16 refusals, want 8", got)
	}
}

// A long healthy stretch must not make the pacer slow to notice that the
// provider now refuses requests.
func TestPacerReactsAfterALongHealthyStretch(t *testing.T) {
	p, _ := newTestPacer()
	for range 500 {
		a, b := p.mustAcquire(t), p.mustAcquire(t)
		a(nil)
		b(nil)
	}
	n := 0
	for ; p.limitNow() == 0; n++ {
		if n > 2*paceWindow {
			t.Fatalf("no limit after %d refusals in a row", n)
		}
		a, b := p.mustAcquire(t), p.mustAcquire(t)
		a(errPaceRefused)
		b(errPaceRefused)
	}
}

func TestPacerHoldsRequestsBackDuringAnOutage(t *testing.T) {
	p, clock := newTestPacer()
	for range paceMinRefusals {
		p.mustAcquire(t)(errPaceRefused)
	}
	if _, err := p.acquire(context.Background(), false, nil); !errors.Is(err, errPaceRefused) {
		t.Fatalf("acquire during an outage = %v, want the provider's refusal", err)
	}
	if ClassifyErrorString(fmt.Errorf("llm queue: %w", errPaceRefused).Error()).Class != ErrorClassRateLimit {
		t.Fatal("a held-back request must still classify as a refusal, so callers back off as usual")
	}

	// One request tries again after the hold; the others wait for its result.
	clock.advance(paceHoldFirst)
	probe := p.mustAcquire(t)
	failed := make(chan error, 1)
	go func() {
		_, err := p.acquire(context.Background(), false, nil)
		failed <- err
	}()
	waitUntil(t, "the second request to queue", func() bool { return p.queued() == 1 })
	probe(errPaceRefused)
	if err := <-failed; !errors.Is(err, errPaceRefused) {
		t.Fatalf("queued request got %v, want the provider's refusal", err)
	}
	if clock.advance(paceHoldFirst); p.now().After(p.holdUntil) {
		t.Fatal("the hold did not grow after a second failure")
	}

	// The first accepted request ends the outage.
	clock.advance(paceHoldLongest)
	p.mustAcquire(t)(nil)
	p.mustAcquire(t)(nil)
}

func TestPacerStepsAsideWhenLoadIsNotTheCause(t *testing.T) {
	p, _ := newTestPacer()
	for i := 0; i < 40; i++ {
		done, err := p.acquire(context.Background(), false, nil)
		if err != nil {
			t.Fatalf("request %d held back although some get through: %v", i, err)
		}
		// Sent one at a time, and still most are refused.
		if i%5 < 2 {
			done(nil)
		} else {
			done(errPaceRefused)
		}
	}
	if p.limitNow() != 0 {
		t.Fatalf("limit = %d, want none when single requests are refused at random", p.limitNow())
	}
}

func TestPacerCanceledWaiterGivesItsTurnBack(t *testing.T) {
	p, _ := newTestPacer()
	p.limit = 1
	running := p.mustAcquire(t)
	ctx, cancel := context.WithCancel(context.Background())
	canceled := make(chan error, 1)
	var waited atomic.Int64
	go func() {
		_, err := p.acquire(ctx, false, func(d time.Duration) { waited.Add(int64(d)) })
		canceled <- err
	}()
	waitUntil(t, "the request to queue", func() bool { return p.queued() == 1 })
	time.Sleep(5 * time.Millisecond)
	cancel()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter got %v", err)
	}
	if waited.Load() < int64(5*time.Millisecond) {
		t.Fatalf("reported %s of waiting, want at least 5ms", time.Duration(waited.Load()))
	}
	running(nil)
	p.mustAcquire(t)(nil)
	if p.inFlight != 0 {
		t.Fatalf("%d requests still counted as in flight", p.inFlight)
	}
}

// paceFleet runs callers against a provider that takes capacity requests at
// once, each caller backing off as the agent loop does (scaled 1:1000), and
// returns what the provider answered.
func paceFleet(p *pacer, callers, capacity int, latency, length time.Duration) (accepted, refused int64) {
	var running, ok, no atomic.Int64
	stop := time.Now().Add(length)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			streak := 0
			for time.Now().Before(stop) {
				done := func(error) {}
				if p != nil {
					var err error
					if done, err = p.acquire(context.Background(), false, nil); err != nil {
						time.Sleep(15 * time.Millisecond)
						continue
					}
				}
				if running.Add(1) > int64(capacity) {
					running.Add(-1)
					no.Add(1)
					done(errPaceRefused)
					streak++
					time.Sleep(min(time.Duration(15<<(streak-1)), 60) * time.Millisecond)
					continue
				}
				time.Sleep(latency)
				running.Add(-1)
				ok.Add(1)
				streak = 0
				done(nil)
			}
		})
	}
	wg.Wait()
	return ok.Load(), no.Load()
}

func TestPacerFindsTheProvidersCapacity(t *testing.T) {
	for _, capacity := range []int{1, 2, 6} {
		t.Run(fmt.Sprintf("capacity=%d", capacity), func(t *testing.T) {
			t.Parallel()
			plainOK, plainNo := paceFleet(nil, 18, capacity, 12*time.Millisecond, 1500*time.Millisecond)
			p := &pacer{now: time.Now}
			pacedOK, pacedNo := paceFleet(p, 18, capacity, 12*time.Millisecond, 1500*time.Millisecond)
			t.Logf("without: %d accepted, %d refused; with: %d accepted, %d refused; limit %d", plainOK, plainNo, pacedOK, pacedNo, p.limitNow())
			if got := p.limitNow(); got < 1 || got > capacity {
				t.Errorf("limit = %d, want at most %d", got, capacity)
			}
			if pacedNo*4 > plainNo {
				t.Errorf("%d refusals with pacing against %d without, want under a quarter", pacedNo, plainNo)
			}
			if pacedOK*10 < plainOK*9 {
				t.Errorf("%d requests done with pacing against %d without", pacedOK, plainOK)
			}
		})
	}
}

func TestClientQueuesForABusyProvider(t *testing.T) {
	var running, most, refused atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		n := running.Add(1)
		defer running.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		if n > 2 {
			refused.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"message":"rate limit exceeded"}}`)
			return
		}
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	defer srv.Close()

	root := NewClient(&config.Config{LLM: "test-model", APIBase: srv.URL, APIKey: "k"})
	var answered, queuedFor atomic.Int64
	var wg sync.WaitGroup
	for range 10 {
		c := root.Clone()
		c.SetQueueWaitHook(func(d time.Duration) { queuedFor.Add(int64(d)) })
		wg.Go(func() {
			for done := 0; done < 5; {
				if _, _, err := c.ChatWithUsage([]Message{{Role: "user", Content: "hi"}}); err != nil {
					time.Sleep(15 * time.Millisecond)
					continue
				}
				answered.Add(1)
				done++
			}
		})
	}
	wg.Wait()
	if answered.Load() != 50 {
		t.Fatalf("%d requests answered, want 50", answered.Load())
	}
	if refused.Load() > 40 {
		t.Errorf("provider refused %d requests; the client did not learn its limit", refused.Load())
	}
	if queuedFor.Load() == 0 {
		t.Error("no queue time was reported, so waiting scans would look idle")
	}
}

func TestPaceKeySeparatesAccounts(t *testing.T) {
	c := NewClient(&config.Config{LLM: "test-model", APIBase: "https://gateway.example/v1", APIKey: "k1", APIKeys: []string{"k2"}})
	ep := Endpoint{URL: "https://gateway.example/v1/chat/completions", Model: "m", APIKey: "k1"}
	pooled := c.paceKey(ep)
	ep.APIKey = "k2"
	if c.paceKey(ep) != pooled {
		t.Error("keys of one pool must share a limit")
	}
	ep.APIKey = "someone-else"
	if c.paceKey(ep) == pooled {
		t.Error("a key outside the pool must not share the pool's limit")
	}
}

func TestPacerServesUrgentRequestsFirst(t *testing.T) {
	p, _ := newTestPacer()
	p.limit = 1
	running := p.mustAcquire(t)
	served := make(chan string, 4)
	for i, name := range []string{"a", "b", "urgent-1", "urgent-2"} {
		go func() {
			done, err := p.acquire(context.Background(), strings.HasPrefix(name, "urgent"), nil)
			if err != nil {
				t.Error(err)
				return
			}
			served <- name
			done(nil)
		}()
		waitUntil(t, name+" to queue", func() bool { return p.queued() == i+1 })
	}
	p.mu.Lock()
	p.probeAt, p.refusedAt = p.now().Add(time.Hour), 2 // keep it at one at a time
	p.mu.Unlock()
	running(nil)
	var order []string
	for range 4 {
		order = append(order, <-served)
	}
	if got := strings.Join(order, " "); got != "urgent-1 urgent-2 a b" {
		t.Fatalf("served %q", got)
	}
}
