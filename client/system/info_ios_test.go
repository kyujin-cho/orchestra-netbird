package system

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetInfoIOSReportedOS(t *testing.T) {
	ctx := context.WithValue(context.Background(), OsNameCtxKey, "iOS")
	ctx = context.WithValue(ctx, OsVersionCtxKey, "26.1")

	info := GetInfo(ctx)
	assert.Equal(t, "ios", info.GoOS, "management's OS version check switches on GoOS")
	assert.Equal(t, "iOS", info.OS)
	assert.Equal(t, "iOS", info.Kernel)
	assert.Equal(t, "26.1", info.OSVersion)
	assert.Equal(t, "26.1", info.KernelVersion)
	assert.Empty(t, info.UIVersion, "nothing sets a NetBird UI user agent")
}

// TestGetInfoIOSPlaceholders documents what iOS reports when the embedder does
// not pass the OS name and version: placeholders that fail OS posture checks.
func TestGetInfoIOSPlaceholders(t *testing.T) {
	info := GetInfo(context.Background())
	assert.Equal(t, "ios", info.GoOS)
	assert.Equal(t, "sysName", info.OS)
	assert.Equal(t, "swVersion", info.OSVersion)
}
