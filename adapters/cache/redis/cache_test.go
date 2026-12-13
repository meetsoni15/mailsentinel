package redis

import (
	"testing"
)

func TestCacheKeyFormatting(t *testing.T) {
	c := NewCache("localhost:6379", "", 0, "ms:")
	defer func() { _ = c.Close() }()

	if got := c.key("dns:A:example.com"); got != "ms:dns:A:example.com" {
		t.Errorf("unexpected key: %q", got)
	}
}
