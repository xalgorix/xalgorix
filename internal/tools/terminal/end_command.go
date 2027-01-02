package terminal

import (
	"bytes"
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Variables so that tests need not wait.
var (
	// endGrace is how long a command's programs get to print what they have
	// before they are killed, and then again the filters behind them.
	endGrace = 3 * time.Second
	// stuckAfter is how long a command does nothing before it counts as stuck.
	// It is above the longest pause a scanner makes on purpose, the five
	// minutes between two probes of nmap -T0.
	stuckAfter = 6 * time.Minute
	stuckCheck = 15 * time.Second
)

// process is one process of a command, as /proc shows it.
type process struct {
	pid, parent, group, session int
	name                        string
	started                     uint64 // with pid, tells a process from a later one with the same pid
	ticks                       uint64 // processor time used
	zombie                      bool
}

func readProcess(pid int) (process, bool) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return process{}, false
	}
	// "pid (name) state parent group session ...", and the name may hold anything.
	open, end := bytes.IndexByte(data, '('), bytes.LastIndexByte(data, ')')
	if open < 0 || end < open {
		return process{}, false
	}
	f := strings.Fields(string(data[end+1:]))
	if len(f) < 20 {
		return process{}, false
	}
	number := func(i int) uint64 { n, _ := strconv.ParseUint(f[i], 10, 64); return n }
	return process{
		pid: pid, name: string(data[open+1 : end]), zombie: f[0] == "Z",
		parent: int(number(1)), group: int(number(2)), session: int(number(3)), //nolint:gosec // G115: process IDs
		ticks: number(11) + number(12), started: number(19),
	}, true
}

// commandProcesses returns the live processes of the command led by leader:
// those of its process group, and their children that moved to a group of their
// own, as everything below "timeout" does. A process that left the session
// (setsid) is meant to outlive the command. groups holds the groups found so
// far; children stay known by them after their parent is gone. The result is
// empty on systems without /proc.
func commandProcesses(leader int, groups map[int]bool) []process {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var all []process
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			if p, ok := readProcess(pid); ok {
				all = append(all, p)
			}
		}
	}
	groups[leader] = true
	session := 0
	for _, p := range all {
		if p.group == leader {
			session = p.session
		}
	}
	mine := make(map[int]bool)
	for grew := true; grew; {
		grew = false
		for _, p := range all {
			if !mine[p.pid] && p.session == session && (groups[p.group] || mine[p.parent]) {
				mine[p.pid], groups[p.group], grew = true, true, true
			}
		}
	}
	var found []process
	for _, p := range all {
		if mine[p.pid] && !p.zombie {
			found = append(found, p)
		}
	}
	return found
}

// starters run other programs. Ended first, they start no further ones.
var starters = map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "nsenter": true}

// filters turn their input into output and end by themselves when it ends.
var filters = map[string]bool{
	"tail": true, "head": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "sort": true, "uniq": true,
	"awk": true, "gawk": true, "mawk": true, "sed": true, "cut": true, "tr": true, "wc": true, "tee": true, "cat": true,
	"jq": true, "column": true, "rev": true, "nl": true, "paste": true, "fold": true, "perl": true, "python": true, "python3": true,
}

// waitsForInput reports whether p is a filter at the end of a pipe.
func waitsForInput(p process) bool {
	if !filters[p.name] && !strings.HasPrefix(p.name, "python3.") {
		return false
	}
	input, err := os.Readlink("/proc/" + strconv.Itoa(p.pid) + "/fd/0")
	return err == nil && strings.HasPrefix(input, "pipe:")
}

// endCommand ends every process of the command led by leader. In
// "scanner | tail -20" all output is still inside tail when the time is up, and
// killing both at once loses it. So the scanner goes first, tail sees the end
// of its input and prints, and what is still there after the grace is killed.
func endCommand(leader int, grace time.Duration) {
	groups := make(map[int]bool)
	running := commandProcesses(leader, groups)
	if grace > 0 {
		for _, p := range running {
			switch {
			case starters[p.name] || p.pid == leader:
				_ = syscall.Kill(p.pid, syscall.SIGKILL)
			case !waitsForInput(p):
				_ = syscall.Kill(p.pid, syscall.SIGTERM)
			}
		}
		producers := func() (left []process) {
			for _, p := range commandProcesses(leader, groups) {
				if !waitsForInput(p) {
					left = append(left, p)
				}
			}
			return left
		}
		for _, p := range waitForNone(grace, producers) {
			_ = syscall.Kill(p.pid, syscall.SIGKILL)
		}
		running = waitForNone(grace, func() []process { return commandProcesses(leader, groups) })
	}
	_ = syscall.Kill(-leader, syscall.SIGKILL)
	for _, p := range running {
		if now, ok := readProcess(p.pid); ok && now.started == p.started {
			_ = syscall.Kill(p.pid, syscall.SIGKILL)
		}
	}
}

var endedOutput = regexp.MustCompile(`(?m)^(?:\[TIMEOUT\] Command killed after|\[STUCK\] Command ended after|Command canceled\.).*\nPartial stdout:\s*Partial stderr:\s*\z`)

// EndedWithoutOutput reports whether a terminal result belongs to a command
// that was ended before it printed anything, so that it shows nothing.
func EndedWithoutOutput(result string) bool {
	return endedOutput.MatchString(result)
}

// waitForNone waits until list is empty, at most for limit, and returns the rest.
func waitForNone(limit time.Duration, list func() []process) []process {
	for end := time.Now().Add(limit); ; time.Sleep(50 * time.Millisecond) {
		if left := list(); len(left) == 0 || time.Now().After(end) {
			return left
		}
	}
}

// activity is what a command did so far.
type activity struct {
	printed, moved int64  // bytes printed, and bytes its programs read and wrote
	ticks          uint64 // processor time, in hundredths of a second
	processes      string // which ones are running
	pausing        bool   // it waits on purpose
}

func commandActivity(leader int, printed int64) activity {
	a := activity{printed: printed}
	var ids strings.Builder
	running := commandProcesses(leader, make(map[int]bool))
	for _, p := range running {
		a.ticks += p.ticks
		a.pausing = a.pausing || p.name == "sleep"
		ids.WriteString(strconv.Itoa(p.pid) + "@" + strconv.FormatUint(p.started, 10) + " ")
		data, _ := os.ReadFile("/proc/" + strconv.Itoa(p.pid) + "/io")
		for _, line := range strings.Split(string(data), "\n") {
			if key, value, _ := strings.Cut(line, ": "); key == "rchar" || key == "wchar" {
				n, _ := strconv.ParseInt(value, 10, 64)
				a.moved += n
			}
		}
	}
	a.processes = ids.String()
	a.pausing = a.pausing || len(running) == 0 // nothing to see here, so do not judge
	return a
}

// waitUntilStuck returns true once the command led by leader did nothing for
// limit, looking once per interval, and false when ctx ends first. A scanner
// that is merely slow still uses some processor time for every request.
func waitUntilStuck(ctx context.Context, leader int, printed *atomic.Int64, limit, interval time.Duration) bool {
	const idleTicks = 5 // what a waiting program uses for its own upkeep
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	last, since := commandActivity(leader, printed.Load()), time.Now()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
		now := commandActivity(leader, printed.Load())
		if now.pausing || now.printed != last.printed || now.moved != last.moved ||
			now.processes != last.processes || now.ticks > last.ticks+idleTicks {
			last, since = now, time.Now()
		} else if time.Since(since) >= limit {
			return true
		}
	}
}
