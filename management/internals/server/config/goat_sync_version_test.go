package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGoatSyncMessageVersions(t *testing.T) {
	components := 1
	c := &Config{
		HighestSupportedSyncMessageVersion:           &components,
		PerAccountHighestSupportedSyncMessageVersion: map[string]int{"account": components},
	}
	assert.Same(t, &components, c.GoatHighestSyncMessageVersion(), "without map signing the configured version stands")
	assert.Equal(t, map[string]int{"account": components}, c.GoatPerAccountSyncMessageVersions())

	unset := &Config{}
	assert.Nil(t, unset.GoatHighestSyncMessageVersion(), "without map signing an unset version stays unset (the highest)")

	c.GoatMapSigning = &GoatMapSigning{GoatnetID: "goatnet-test"}
	v := c.GoatHighestSyncMessageVersion()
	require.NotNil(t, v, "with map signing the version is held")
	assert.Equal(t, 0, *v, "with map signing only the legacy network map, the signed format, is sent")
	assert.Nil(t, c.GoatPerAccountSyncMessageVersions(), "with map signing no account is raised above the legacy network map")
}
