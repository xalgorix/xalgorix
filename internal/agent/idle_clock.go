package agent

import (
	"slices"
	"time"
)

const (
	// maxCommandCredit is how much running-command time may be left out of the
	// idle time between two pieces of evidence. One long scan of a large target
	// is work; hours of repeated commands without a result are not.
	maxCommandCredit = watchdogProcessMaxDuration
	// idleStopGrace is how long after a command or a model request ends the
	// watchdog leaves the agent alone, so its own loop can move on to another
	// task first.
	idleStopGrace = 2 * time.Minute
	// idleRecheck is how often the watchdog looks again while a command runs or
	// a model request is open.
	idleRecheck = 15 * time.Second
	// maxIdleOverrun is how long past the idle limit the watchdog still waits
	// for running commands. A command is killed after
	// watchdogProcessMaxDuration, checked on a 30-second tick, so one that runs
	// when the limit is reached gets to end and still leaves the grace after it;
	// a model turn of many long commands, one after another, does not keep a
	// scan without evidence going for hours.
	maxIdleOverrun = watchdogProcessMaxDuration + idleStopGrace + time.Minute
)

// idleClock measures how long a scan has gone without new assessment evidence.
// All agents of a scan share it. Waiting for the model provider does not count,
// a failed request included, and neither does running a command, up to
// maxCommandCredit. Agents that wait or run commands at the same time are
// counted once. Guarded by scanBudget.persistMu.
type idleClock struct {
	progressAt  time.Time
	pausedUntil time.Time

	commands       int
	commandsSince  time.Time
	commandsCredit time.Duration

	// requests holds when each open model request was sent.
	requests []time.Time
	// workEnded is when a command or a model request ended last.
	workEnded time.Time

	// overdueAt is when the watchdog first found the idle limit reached in
	// this idle period.
	overdueAt time.Time
}

// restart begins a new idle period now.
func (c *idleClock) restart(now time.Time) {
	// Waiting before now is no part of the new period, also when it is reported
	// later (see requestEnded).
	c.progressAt, c.pausedUntil, c.commandsCredit, c.overdueAt = now, now, 0, time.Time{}
	if c.commands > 0 {
		c.commandsSince = now
	}
}

func (c *idleClock) startIfUnset(now time.Time) {
	if c.progressAt.IsZero() {
		c.restart(now)
	}
}

// pause leaves the next d out of the idle time, except for the part another
// agent's wait already covers.
func (c *idleClock) pause(now time.Time, d time.Duration) {
	c.startIfUnset(now)
	from, until := now, now.Add(d)
	if c.pausedUntil.After(from) {
		from = c.pausedUntil
	}
	if until.After(from) {
		c.progressAt = c.progressAt.Add(until.Sub(from))
		c.pausedUntil = until
	}
}

func (c *idleClock) commandStarted(now time.Time) {
	c.startIfUnset(now)
	if c.commands == 0 {
		c.commandsSince = now
	}
	c.commands++
}

func (c *idleClock) commandEnded(now time.Time) {
	c.commands--
	if c.commands == 0 {
		c.commandsCredit += now.Sub(c.commandsSince)
		c.workEnded = now
	}
}

func (c *idleClock) requestStarted(now time.Time) {
	c.startIfUnset(now)
	c.requests = append(c.requests, now)
}

// requestEnded closes the request sent at the given time. A failed one was a
// wait for the provider, so its time is left out of the idle time.
func (c *idleClock) requestEnded(now, sent time.Time, failed bool) {
	if i := slices.IndexFunc(c.requests, sent.Equal); i >= 0 {
		c.requests = slices.Delete(c.requests, i, i+1)
	}
	if failed {
		c.pause(sent, now.Sub(sent))
	}
	c.workEnded = now
}

// credit is the running-command time left out of this idle period so far.
func (c *idleClock) credit(now time.Time) time.Duration {
	credit := c.commandsCredit
	if c.commands > 0 {
		credit += now.Sub(c.commandsSince)
	}
	return shorterOf(max(0, credit), maxCommandCredit)
}

// shorterOf is min for durations. The package's tests define their own min
// for ints, which hides the builtin in a test build.
func shorterOf(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// idle is the time spent without evidence that counts.
func (c *idleClock) idle(now time.Time) time.Duration {
	if c.progressAt.IsZero() {
		return 0
	}
	return max(0, now.Sub(c.progressAt)-c.credit(now))
}

// untilStop is how long the watchdog should wait before it looks again, or 0
// when the scan has been idle for limit and nothing is left to wait for. A
// running command ends by its own time limit, and the agent can then skip the
// task it belongs to. Stopping the scan in the middle would lose every task
// that is still open. The wait for commands ends maxIdleOverrun after the limit
// was reached, whatever still runs.
//
// A model request that was open when the limit was reached is waited for as
// well. It ends by its own timeout, and only then is it known whether its time
// counts: a provider that does not answer is an outage, not an idle scan.
func (c *idleClock) untilStop(now time.Time, limit time.Duration) time.Duration {
	if remaining := limit - c.idle(now); remaining > 0 {
		c.overdueAt = time.Time{}
		return remaining
	}
	if c.overdueAt.IsZero() {
		c.overdueAt = now
	}
	for _, sent := range c.requests {
		if !sent.After(c.overdueAt) {
			return idleRecheck
		}
	}
	left := maxIdleOverrun - now.Sub(c.overdueAt)
	if left <= 0 {
		return 0
	}
	if c.commands > 0 {
		return shorterOf(idleRecheck, left)
	}
	if since := now.Sub(c.workEnded); !c.workEnded.IsZero() && since < idleStopGrace {
		return shorterOf(idleStopGrace-since, left)
	}
	return 0
}

// idleLimitSkipMessage answers a command left unrun because the scan's idle
// time ran out earlier in the same turn.
const idleLimitSkipMessage = "Not run: the scan found no new assessment evidence within its idle limit while the earlier calls of this turn ran. Read their results and the current plan, then choose the next step."

// isLongCommandTool reports whether a tool runs commands that may take up to
// the long command limit.
func isLongCommandTool(name string) bool {
	return name == "terminal_execute" || name == "batch_exec"
}

// idleLimitSkips reports whether call i of a model turn is a long command to
// leave unrun, because the scan's idle time ran out while the earlier calls of
// the turn ran.
func (a *Agent) idleLimitSkips(i int, toolName string) bool {
	return i > 0 && isLongCommandTool(toolName) && a.semanticIdleRemaining() <= 0
}

// trackCommand marks a tool call as running until the returned function is
// called. Waiting for a delegated agent is not a command: that agent's own
// commands count.
func (a *Agent) trackCommand(toolName string) func() {
	switch toolName {
	case "create_agent", "spawn_agent", "check_agent", "wait_agent":
		return func() {}
	}
	if a.scanBudget == nil {
		return func() {}
	}
	a.scanBudget.persistMu.Lock()
	a.scanBudget.idle.commandStarted(time.Now())
	a.scanBudget.persistMu.Unlock()
	return func() {
		a.scanBudget.persistMu.Lock()
		a.scanBudget.idle.commandEnded(time.Now())
		a.scanBudget.persistMu.Unlock()
	}
}

// trackModelRequest marks a model request as open until the returned function
// is called with the request's error. That function returns how long the request
// took, without the time it was queued for its turn.
func (a *Agent) trackModelRequest() func(error) time.Duration {
	sent := time.Now()
	a.queueWait.Store(0)
	if a.scanBudget != nil {
		a.scanBudget.persistMu.Lock()
		a.scanBudget.idle.requestStarted(sent)
		a.scanBudget.persistMu.Unlock()
	}
	return func(err error) time.Duration {
		now := time.Now()
		if a.scanBudget != nil {
			a.scanBudget.persistMu.Lock()
			a.scanBudget.idle.requestEnded(now, sent, err != nil)
			a.scanBudget.persistMu.Unlock()
		}
		return now.Sub(sent) - time.Duration(a.queueWait.Load())
	}
}
