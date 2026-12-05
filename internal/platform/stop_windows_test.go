package platform

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestStopWithoutListener(t *testing.T) {
	assert.ErrorIs(t, RequestStop(os.Getpid()), ErrNoStopListener)
}

func TestInThisSession(t *testing.T) {
	assert.True(t, inThisSession(os.Getpid()))
	assert.False(t, inThisSession(-1))
}

func TestRequestStopClosesListenerChannel(t *testing.T) {
	stopCh, release, err := ListenStopRequest()
	require.NoError(t, err)
	t.Cleanup(release)

	require.NoError(t, RequestStop(os.Getpid()))

	select {
	case <-stopCh:
	case <-time.After(5 * time.Second):
		require.Fail(t, "the stop channel did not close")
	}
	release()
	release()
}
