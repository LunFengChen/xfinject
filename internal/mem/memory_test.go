package mem

import (
	"errors"
	"testing"
)

func TestDiscardRemotePrivatePagesCachesUnsupported(t *testing.T) {
	prevUnsupported := remoteDiscardUnsupported
	prevLogged := remoteDiscardFallbackLogged
	t.Cleanup(func() {
		remoteDiscardUnsupported = prevUnsupported
		remoteDiscardFallbackLogged = prevLogged
	})

	remoteDiscardUnsupported = true
	remoteDiscardFallbackLogged = false
	if err := DiscardRemotePrivatePages(1, 0x1000, 16); !errors.Is(err, ErrRemoteDiscardUnsupported) {
		t.Fatalf("cached unsupported: %v", err)
	}

	DiscardTrapPageBestEffort(1, 0x1000, 16, "unit-test")
	if !remoteDiscardFallbackLogged {
		t.Fatal("expected one explicit process_madvise fallback log")
	}
	loggedAfterFirst := remoteDiscardFallbackLogged
	DiscardTrapPageBestEffort(1, 0x2000, 16, "unit-test-again")
	if !loggedAfterFirst || !remoteDiscardFallbackLogged {
		t.Fatal("fallback log latch should stay set after the first notice")
	}
}
