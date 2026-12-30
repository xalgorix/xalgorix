package llm

import (
	"context"
	"errors"
	"log"
	"slices"
	"sync"
	"time"
)

// This file paces requests to a provider that accepts fewer at a time than the
// running scans send.
//
// Without it every refused scan sleeps 15 to 60 seconds and tries again by
// chance: most requests are refused, and a slot the provider frees up stays idle
// until some scan happens to wake. The pacer learns how many requests the
// provider takes at once and queues the rest here, first come first served, so a
// free slot is used at once.
//
// It does nothing until a provider refuses most of what it gets, so healthy
// providers and occasional overloads are not slowed down.

const (
	// paceMinRefusals is how many refusals a round needs before the pacer reacts.
	paceMinRefusals = 3
	// paceWindow is how many recent outcomes a round weighs, so a long healthy
	// stretch does not hide that the provider now refuses requests.
	paceWindow = 16
	// paceProbeFirst and paceProbeLongest bound the wait before the pacer tries again
	// a number of requests that the provider refused.
	paceProbeFirst   = time.Minute
	paceProbeLongest = 16 * time.Minute
	// paceHoldFirst and paceHoldLongest bound how long requests are held back after a
	// provider refused even single requests.
	paceHoldFirst   = 5 * time.Second
	paceHoldLongest = 30 * time.Second
	// paceOff is how long the pacer stays out of the way once it finds that the
	// refusals do not depend on how many requests run at once.
	paceOff = 15 * time.Minute
	// paceTick is how often a queued request reports that it is waiting.
	paceTick = 10 * time.Second
)

type paceOutcome int

const (
	paceOther paceOutcome = iota // failed for a reason that says nothing about load
	paceAccepted
	paceRefused
)

// paceOutcomeOf classifies the result of a request.
func paceOutcomeOf(err error) paceOutcome {
	if err == nil {
		return paceAccepted
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return paceOther
	}
	switch ClassifyErrorString(err.Error()).Class {
	case ErrorClassRateLimit, ErrorClassOverloaded, ErrorClassQuotaExhausted:
		return paceRefused
	}
	return paceOther
}

type paceWaiter struct {
	ready chan struct{}
	first bool // goes ahead of ordinary requests
	seq   uint64
	err   error
}

// pacer limits the requests in flight to one provider endpoint.
//
// A round is the set of outcomes since the limit last changed. Results of
// requests sent before that change are ignored, so one burst of refusals counts
// once.
type pacer struct {
	mu  sync.Mutex
	now func() time.Time

	limit    int // most requests at once; 0 = no limit
	inFlight int
	peak     int // most in flight during this round
	queue    []*paceWaiter

	seq      uint64 // number of the last request sent
	roundSeq uint64 // requests up to this one belong to an earlier round
	accepted int
	refused  int

	proven    int       // highest limit the provider kept up with
	refusedAt int       // limit the provider refused last; 0 = none
	probeAt   time.Time // when refusedAt may be tried again
	probeWait time.Duration

	hold      time.Duration
	holdUntil time.Time
	holdErr   error
	offUntil  time.Time
}

var (
	pacersMu sync.Mutex
	pacers   = map[string]*pacer{}
)

// pacerFor returns the process-wide pacer of a provider endpoint.
func pacerFor(key string) *pacer {
	pacersMu.Lock()
	defer pacersMu.Unlock()
	p := pacers[key]
	if p == nil {
		p = &pacer{now: time.Now}
		pacers[key] = p
	}
	return p
}

// acquire waits for a turn, ahead of ordinary requests if first is set. It
// returns the function that reports the outcome; the caller must call it exactly
// once. onWait, if set, receives the time spent waiting, in steps while the wait
// lasts. It fails with the provider's last refusal while requests are held back,
// so callers go through their usual bounded backoff without sending anything.
func (p *pacer) acquire(ctx context.Context, first bool, onWait func(time.Duration)) (func(error), error) {
	p.mu.Lock()
	if p.now().Before(p.holdUntil) {
		err := p.holdErr
		p.mu.Unlock()
		return nil, err
	}
	if p.limit == 0 || (p.inFlight < p.limit && len(p.queue) == 0) {
		seq := p.sendLocked()
		p.mu.Unlock()
		return func(err error) { p.release(seq, err) }, nil
	}
	w := &paceWaiter{ready: make(chan struct{}), first: first}
	at := len(p.queue)
	if first {
		if i := slices.IndexFunc(p.queue, func(other *paceWaiter) bool { return !other.first }); i >= 0 {
			at = i
		}
	}
	p.queue = slices.Insert(p.queue, at, w)
	p.mu.Unlock()

	last := time.Now()
	report := func() {
		if onWait != nil {
			onWait(time.Since(last))
		}
		last = time.Now()
	}
	defer report()
	tick := time.NewTicker(paceTick)
	defer tick.Stop()
	for {
		select {
		case <-w.ready:
			if w.err != nil {
				return nil, w.err
			}
			return func(err error) { p.release(w.seq, err) }, nil
		case <-ctx.Done():
			p.leave(w)
			return nil, ctx.Err()
		case <-tick.C:
			report()
		}
	}
}

func (p *pacer) sendLocked() uint64 {
	p.inFlight++
	p.peak = max(p.peak, p.inFlight)
	p.seq++
	return p.seq
}

// leave takes a canceled waiter out of the queue, or gives its turn back when
// it had just been called.
func (p *pacer) leave(w *paceWaiter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i := slices.Index(p.queue, w); i >= 0 {
		p.queue = slices.Delete(p.queue, i, i+1)
		return
	}
	if w.err == nil {
		p.inFlight--
		p.admitLocked()
	}
}

func (p *pacer) admitLocked() {
	for len(p.queue) > 0 && (p.limit == 0 || p.inFlight < p.limit) {
		w := p.queue[0]
		p.queue = p.queue[1:]
		w.seq = p.sendLocked()
		close(w.ready)
	}
}

func (p *pacer) release(seq uint64, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inFlight--
	if seq > p.roundSeq {
		switch paceOutcomeOf(err) {
		case paceAccepted:
			if p.hold > 0 {
				p.hold, p.holdUntil, p.refused = 0, time.Time{}, 0
			}
			p.accepted++
			p.raiseLocked()
		case paceRefused:
			p.refused++
			p.cutLocked(err)
		}
		if p.accepted+p.refused >= max(paceWindow, 2*p.limit) {
			p.accepted /= 2
			p.refused /= 2
		}
	}
	p.admitLocked()
}

func (p *pacer) newRoundLocked(limit int) {
	p.limit = limit
	p.accepted, p.refused = 0, 0
	p.peak = p.inFlight
	p.roundSeq = p.seq
}

// raiseLocked allows one more request at a time once the provider kept up with
// the current limit and something is waiting.
func (p *pacer) raiseLocked() {
	if p.limit == 0 || p.accepted < p.limit || p.refused*4 > p.accepted {
		return
	}
	p.proven = p.limit
	if p.proven >= p.refusedAt {
		p.refusedAt, p.probeWait = 0, 0
	}
	next := p.limit + 1
	if len(p.queue) == 0 || (next == p.refusedAt && p.now().Before(p.probeAt)) {
		return
	}
	p.newRoundLocked(next)
}

// cutLocked lowers the limit once the provider refused most of a round.
func (p *pacer) cutLocked(err error) {
	now := p.now()
	if p.refused < paceMinRefusals || p.refused <= p.accepted || now.Before(p.offUntil) {
		return
	}
	level := p.peak
	if p.limit > 0 {
		level = min(level, p.limit)
	}
	if level <= 1 {
		if p.accepted >= paceMinRefusals {
			// Single requests get through about as often as not, so the number
			// sent at once is not what the provider objects to.
			log.Printf("[llm] Refusals do not depend on the number of requests at once; not limiting them for %s", paceOff)
			p.offUntil = now.Add(paceOff)
			p.proven, p.refusedAt, p.probeWait = 0, 0, 0
			p.newRoundLocked(0)
			return
		}
		if p.accepted > 0 {
			return
		}
		p.holdLocked(now, err)
		return
	}

	next := level / 2
	if p.proven > 0 && p.proven < level {
		// A failed try of a higher number: go back to the one that worked.
		next = max(next, p.proven)
		p.probeWait = min(max(p.probeWait*2, paceProbeFirst), paceProbeLongest)
	} else {
		p.proven = 0
		p.probeWait = paceProbeFirst
	}
	p.refusedAt = level
	p.probeAt = now.Add(p.probeWait)
	log.Printf("[llm] Provider refused %d of %d requests with %d at once; sending %d at once (%s)",
		p.refused, p.refused+p.accepted, level, next, SafeErrorDiagnostic(err))
	p.newRoundLocked(next)
}

// holdLocked stops sending for a while after the provider refused even single
// requests, as it does during an outage or once a usage quota is spent.
func (p *pacer) holdLocked(now time.Time, err error) {
	if p.hold == 0 {
		log.Printf("[llm] Provider refuses single requests; trying one now and then until it recovers (%s)", SafeErrorDiagnostic(err))
	}
	p.hold = min(max(p.hold*2, paceHoldFirst), paceHoldLongest)
	p.holdUntil = now.Add(p.hold)
	p.holdErr = err
	p.newRoundLocked(1)
	p.refused = paceMinRefusals - 1 // one more refusal is enough to hold again
	for _, w := range p.queue {
		w.err = err
		close(w.ready)
	}
	p.queue = nil
}
