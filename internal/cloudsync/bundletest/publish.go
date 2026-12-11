// Package bundletest publishes synthetic verdicts for PMG tests.
package bundletest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/safefile"
)

// Publish writes the object first and then replaces the publication state,
// as a separate bundle sync would. The returned path names the object.
func Publish(dir string, writer *malysisbundle.Writer, revision uint64, generatedAt time.Time) (string, error) {
	var data bytes.Buffer
	if err := writer.Write(&data); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data.Bytes())
	digest := hex.EncodeToString(sum[:])
	path := filepath.Join(dir, digest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data.Bytes(), 0o600); err != nil {
		return "", err
	}
	state, err := json.Marshal(map[string]any{"version": 1, "revision": revision, "generated_at": generatedAt, "sha256": digest})
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, "state.tmp")
	if err := os.WriteFile(tmp, state, 0o600); err != nil {
		return "", err
	}
	return path, safefile.RenameReplace(tmp, filepath.Join(dir, "state.json"))
}
