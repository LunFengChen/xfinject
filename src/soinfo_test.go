package xfinject

import (
	"encoding/binary"
	"testing"
)

func TestPathMatchesPayload(t *testing.T) {
	payload := "/data/user/0/com.example/files/.org.chromium.123.tmp"
	for _, path := range []string{
		payload,
		payload + " (deleted)",
		"/mnt/expand/user/0/com.example/files/.org.chromium.123.tmp",
	} {
		if !pathMatchesPayload(path, payload) {
			t.Fatalf("expected %q to match %q", path, payload)
		}
	}
	if pathMatchesPayload("/data/user/0/com.example/files/libother.so", payload) {
		t.Fatal("unexpected path match")
	}
	if pathMatchesPayload("/", payload) {
		t.Fatal("unexpected root path match")
	}
}

func TestContainsUint64Aligned(t *testing.T) {
	buf := make([]byte, 32)
	binary.LittleEndian.PutUint64(buf[16:24], 0x1122334455667788)
	if !containsUint64Aligned(buf, 0x1122334455667788) {
		t.Fatal("expected aligned handle match")
	}
	binary.LittleEndian.PutUint64(buf[3:11], 0xaabbccddeeff0011)
	if containsUint64Aligned(buf, 0xaabbccddeeff0011) {
		t.Fatal("unexpected unaligned handle match")
	}
}
