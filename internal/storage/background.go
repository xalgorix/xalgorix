package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// A scan saves its progress several times per step, and forcing one file to a
// slow disk can take a second. WriteLater does the forcing next to the scan
// instead of in its way: one goroutine per directory writes the newest version
// of each file, and versions that were replaced while it was busy are skipped.
// Every file on disk is complete at all times, as with WriteAtomic.
//
// All writes of a path must use WriteLater. WriteAtomic does not know about the
// queue, so an older queued version could replace what it wrote.

// Limits for Settle.
const (
	// UntilWritten waits as long as it takes.
	UntilWritten time.Duration = -1
	// Briefly is enough for a disk that keeps up, so that a failure is seen at
	// once there. With a slower disk the caller goes on.
	Briefly = 100 * time.Millisecond
)

// maxBehind is how long a file may stay unwritten before Settle waits for it
// whatever its limit is. It bounds what a crash can cost when the disk hangs.
var maxBehind = 30 * time.Second

// Write is a file on its way to the disk.
type Write struct {
	dst    string
	data   []byte
	queued time.Time
	done   chan struct{}
	err    error // valid once done is closed
}

type writeQueue struct {
	writing []*Write
	waiting []*Write
}

var (
	queuesMu sync.Mutex
	queues   = map[string]*writeQueue{} // by directory; only while there is work
)

// WriteLater queues data as the new content of dst and returns at once. Pass
// the result to Settle, now or later, to learn about a failure. The caller must
// not change data afterwards.
func WriteLater(dst string, data []byte) *Write {
	dir := filepath.Dir(dst)
	queuesMu.Lock()
	defer queuesMu.Unlock()
	q := queues[dir]
	if q == nil {
		q = &writeQueue{}
		queues[dir] = q
		go q.run(dir)
	}
	w := &Write{dst: dst, queued: time.Now(), done: make(chan struct{})}
	if i := slices.IndexFunc(q.waiting, func(old *Write) bool { return old.dst == dst }); i >= 0 {
		w = q.waiting[i]
		q.waiting = slices.Delete(q.waiting, i, i+1)
	}
	w.data = data
	q.waiting = append(q.waiting, w)
	return w
}

// Settle waits up to limit for the writes. It returns those that are not
// finished, which the caller passes in again next time, and the failures of the
// finished ones. A nil write is skipped.
func Settle(limit time.Duration, writes ...*Write) ([]*Write, error) {
	var timeout <-chan time.Time
	if limit >= 0 {
		timer := time.NewTimer(limit)
		defer timer.Stop()
		timeout = timer.C
	}
	var unfinished []*Write
	var failures []error
	expired := false
	for _, w := range writes {
		if w == nil {
			continue
		}
		if !expired {
			select {
			case <-w.done:
			case <-timeout:
				expired = true
			}
		}
		if expired {
			select {
			case <-w.done:
			default:
				if time.Since(w.queued) < maxBehind {
					unfinished = append(unfinished, w)
					continue
				}
				<-w.done
			}
		}
		failures = append(failures, w.err)
	}
	return unfinished, errors.Join(failures...)
}

// WaitWritten returns when no queued version of dst is left.
func WaitWritten(dst string) {
	queuesMu.Lock()
	var last *Write
	if q := queues[filepath.Dir(dst)]; q != nil {
		for _, w := range slices.Concat(q.writing, q.waiting) {
			if w.dst == dst {
				last = w
			}
		}
	}
	queuesMu.Unlock()
	_, _ = Settle(UntilWritten, last)
}

func (q *writeQueue) run(dir string) {
	for {
		queuesMu.Lock()
		q.writing, q.waiting = q.waiting, nil
		batch := q.writing
		if len(batch) == 0 {
			delete(queues, dir)
			queuesMu.Unlock()
			return
		}
		queuesMu.Unlock()

		renamed := false
		for _, w := range batch {
			if old, err := os.ReadFile(w.dst); err == nil && bytes.Equal(old, w.data) {
				continue
			}
			if w.err = replaceFile(w.dst, w.data); w.err == nil {
				renamed = true
			}
		}
		if renamed { // once for all of them
			if err := syncDir(dir); err != nil {
				for _, w := range batch {
					w.err = errors.Join(w.err, err)
				}
			}
		}
		for _, w := range batch {
			close(w.done)
		}
	}
}
