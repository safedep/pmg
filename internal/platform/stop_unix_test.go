//go:build unix

package platform

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenStopRequestUnixUsesSignals(t *testing.T) {
	stopCh, release, err := ListenStopRequest()
	require.NoError(t, err)
	assert.Nil(t, stopCh)
	release()
}

func TestRequestStopMissingProcess(t *testing.T) {
	assert.ErrorIs(t, RequestStop(999999999), ErrNoStopListener)
}
