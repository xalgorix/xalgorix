package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

// A browser that freezes while it starts never answers. The library waits for
// it without a limit and, for a browser it downloaded, while it holds a lock
// that every other browser on the machine needs to start. One frozen start
// therefore stopped the browser in all scans.

// Variables so that tests need not wait.
var (
	// browserStartLimit is for one start, up to a usable connection. A start
	// takes a few seconds, and up to half a minute on a busy machine.
	browserStartLimit = 90 * time.Second
	// browserCheckLimit is for the first run of a downloaded browser.
	browserCheckLimit = time.Minute
	// browserDownloadLimit is for about 170 MB.
	browserDownloadLimit = 15 * time.Minute
)

var errStartCutShort = errors.New("browser start cut short")

// startCutShort tells why a start ended: it took too long, or nobody wants the
// browser any more.
func startCutShort(ctx context.Context, limit time.Duration) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: no answer within %s, so it was ended. Starting it again may work; if it does not, go on with HTTP requests", errStartCutShort, limit)
	}
	return fmt.Errorf("%w: %w", errStartCutShort, ctx.Err())
}

// lockEndingStart locks one of the store's locks. A start, which holds both,
// is given up, also one that begins during the wait.
func (s *browserStore) lockEndingStart(mu *sync.Mutex) {
	for !mu.TryLock() {
		if giveUp := s.starting.Load(); giveUp != nil {
			(*giveUp)()
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// launchWithin starts the browser and returns its DevTools address. It returns
// when ctx ends, whatever the browser does, and then no browser is left behind.
func launchWithin(ctx context.Context, ln *launcher.Launcher, profile string) (string, error) {
	type result struct {
		url string
		err error
	}
	done := make(chan result, 1)
	ln = ln.Context(ctx)
	go func() {
		u, err := ln.Launch()
		done <- result{u, err}
	}()
	select {
	case r := <-done:
		return r.url, r.err
	case <-ctx.Done():
	}
	go func() {
		// Launch ends the browser itself, unless it waits for something that
		// does not know about ctx: then end the browser it may have started.
		var r result
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			ln.Kill()
			r = <-done
		}
		if r.err == nil {
			ln.Kill()
		}
		_ = os.RemoveAll(profile)
	}()
	return "", ctx.Err()
}

var (
	// downloadTurn lets one scan at a time check or download the browser. It is
	// a channel so that waiting for it can end.
	downloadTurn = make(chan struct{}, 1)
	// checkedBrowsers holds the downloaded browsers that ran once.
	checkedBrowsers sync.Map
)

// downloadedBrowser returns the path of the library's own browser and downloads
// it when it is missing or damaged. It does what launcher.Browser.Get does, but
// checks the browser only once, without the lock, and with time limits.
func downloadedBrowser(ctx context.Context, b *launcher.Browser) (string, error) {
	path := b.BinPath()
	select {
	case downloadTurn <- struct{}{}:
		defer func() { <-downloadTurn }()
	case <-ctx.Done():
		return "", startCutShort(ctx, 0)
	}
	if _, err := os.Stat(path); err == nil {
		if _, ok := checkedBrowsers.Load(path); ok {
			return path, nil
		}
		err := checkBrowser(ctx, path)
		if err == nil {
			checkedBrowsers.Store(path, true)
			return path, nil
		}
		if errors.Is(err, errStartCutShort) {
			return "", err // slow or frozen, which is no reason to download it again
		}
		log.Printf("[browser] The downloaded browser does not run, downloading it again: %v", err)
	}

	ctx, cancel := context.WithTimeout(ctx, browserDownloadLimit)
	defer cancel()
	// The library's lock, for another process that downloads to the same folder.
	unlock, err := lockPort(ctx, b.LockPort)
	if err != nil {
		return "", startCutShort(ctx, browserDownloadLimit)
	}
	defer unlock()
	log.Printf("[browser] No system browser found, downloading Chromium to %s (first run)", b.RootDir)
	_ = os.RemoveAll(b.Dir())
	b.Context = ctx
	if err := b.Download(); err != nil {
		if ctx.Err() != nil {
			return "", startCutShort(ctx, browserDownloadLimit)
		}
		return "", err
	}
	return path, nil
}

// checkBrowser runs the browser once, as launcher.Browser.Validate does.
func checkBrowser(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, browserCheckLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--headless", "--no-sandbox", "--use-mock-keychain",
		"--disable-dev-shm-usage", "--disable-gpu", "--dump-dom", "about:blank")
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	switch {
	case ctx.Err() != nil:
		return startCutShort(ctx, browserCheckLimit)
	case err != nil && strings.Contains(string(out), "error while loading shared libraries"):
		return nil // the file is fine, the system lacks something
	case err != nil:
		return fmt.Errorf("%w\n%s", err, out)
	case !bytes.Contains(out, []byte("<html><head></head><body></body></html>")):
		return errors.New("the browser does not support headless mode")
	}
	return nil
}

// lockPort takes the lock of leakless.LockPort: whoever listens on the port has it.
func lockPort(ctx context.Context, port int) (unlock func(), err error) {
	for {
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return func() { _ = l.Close() }, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
