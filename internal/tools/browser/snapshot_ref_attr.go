package browser

import (
	"crypto/rand"
	"strings"
)

// snapshotRefAttr is the DOM attribute takeSnapshot sets on elements so that
// @eN refs resolve. The page's own scripts can read it, and session-replay or
// analytics tools on the target may record it, so it is a random brand-free
// name chosen once per process instead of a fixed scanner-identifying one. The
// random part also keeps it from colliding with an attribute the page uses.
var snapshotRefAttr = newSnapshotRefAttr()

// snapshotRefAttrPlaceholder marks where the snapshot script uses the attribute.
const snapshotRefAttrPlaceholder = "__SNAPSHOT_REF_ATTR__"

func newSnapshotRefAttr() string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	for attempt := 0; attempt < 8; attempt++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			break
		}
		for i := range b {
			b[i] = letters[int(b[i])%len(letters)]
		}
		if name := string(b); !strings.Contains(name, "xalg") {
			return "data-" + name
		}
	}
	return "data-qmvrtkzp" // system RNG failure only; still brand-free
}
