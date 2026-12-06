package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// orchestraVersion is what an orchestra build stamps into version with
// -ldflags "-X github.com/netbirdio/netbird/version.version=0.84.1-orchestra"
// (see client/embed/BUILD_TAGS.md). The number is the NetBird release
// the fork is based on and must be raised whenever the fork is rebased.
const orchestraVersion = "0.84.1-orchestra"

// TestMeetsMinVersionForkSuffix documents how management's NB version posture
// check sees the fork's version: everything after the first "-" is cut, so it
// is checked as the NetBird base it was built from. A server minimum above that
// base fails until the fork is rebased onto a newer NetBird release.
func TestMeetsMinVersionForkSuffix(t *testing.T) {
	orig := version
	t.Cleanup(func() { version = orig })
	version = orchestraVersion

	reported := NetbirdVersion()
	require.Equal(t, orchestraVersion, reported)
	assert.False(t, IsDevelopmentVersion(reported), "a stamped fork version is a release version")

	for _, tc := range []struct {
		minVer string
		want   bool
	}{
		{minVer: "0.26.0", want: true},
		{minVer: "0.84.0", want: true},
		{minVer: "0.84.1", want: true},
		{minVer: "0.84.2", want: false},
		{minVer: "0.85.0", want: false},
		{minVer: "1.0.0", want: false},
	} {
		t.Run(tc.minVer, func(t *testing.T) {
			got, err := MeetsMinVersion(tc.minVer, reported)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestMeetsMinVersionDevelopment documents that an unstamped build, which
// reports "development", fails every NB version posture check: the string is
// not a version, so the check errors and management treats it as failed.
func TestMeetsMinVersionDevelopment(t *testing.T) {
	for _, minVer := range []string{"0.0.1", "0.84.1"} {
		got, err := MeetsMinVersion(minVer, DevelopmentVersion)
		assert.Error(t, err, "min %s", minVer)
		assert.False(t, got, "min %s", minVer)
	}
}
