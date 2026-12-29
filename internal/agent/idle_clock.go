package agent

import "time"

const (
	// maxCommandCredit is how much running-command time may be left out of the
	// idle time between two pieces of evidence. One long scan of a large target
	// is work; hours of repeated commands without a result are not.
	maxCommandCredit = watchdogProcessMaxDuration
	// idleStopGrace is how long after a command ends the watchdog leaves the
	// agent alone, so its own loop can move on to another task first.
	idleStopGrace = 2 * time.Minute
	// idleRecheck is how often the watchdog looks again while a command runs.
	idleRecheck = 15 * time.Second
)

// idleClock measures how long a scan has gone without new assessment evidence.
// All agents of a scan share it. Waiting for the model provider does not count,
// and neither does running a command, up to maxCommandCredit. Agents that wait
// or run commands at the same time are counted once. Guarded by
// scanBudget.persistMu.
type idleClock struct {
	progressAt  time.Time
	pausedUntil time.Time

	commands       int
	commandsSince  time.Time
	commandsEnded  time.Time
	commandsCredit time.Duration
}

// restart begins a new idle period now.
func (c *idleClock) restart(now time.Time) {
	c.progressAt, c.pausedUntil, c.commandsCredit = now, time.Time{}, 0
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
		c.commandsEnded = now
	}
}

// idle is the time spent without evidence that counts.
func (c *idleClock) idle(now time.Time) time.Duration {
	if c.progressAt.IsZero() {
		return 0
	}
	credit := c.commandsCredit
	if c.commands > 0 {
		credit += now.Sub(c.commandsSince)
	}
	if credit > maxCommandCredit {
		credit = maxCommandCredit
	}
	return max(0, now.Sub(c.progressAt)-credit)
}

// untilStop is how long the watchdog should wait before it looks again, or 0
// when the scan has been idle for limit and nothing is left to wait for. A
// running command ends by its own time limit, and the agent can then skip the
// task it belongs to. Stopping the scan in the middle would lose every task
// that is still open.
func (c *idleClock) untilStop(now time.Time, limit time.Duration) time.Duration {
	if remaining := limit - c.idle(now); remaining > 0 {
		return remaining
	}
	if c.commands > 0 {
		return idleRecheck
	}
	if since := now.Sub(c.commandsEnded); !c.commandsEnded.IsZero() && since < idleStopGrace {
		return idleStopGrace - since
	}
	return 0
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
