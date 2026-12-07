//go:build linux

package platform

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"github.com/safedep/dry/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestShimFilesystemRulesSkipUnopenablePaths(t *testing.T) {
	worktree := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: /elsewhere\n"), 0o644))

	err := applyShimFilesystemRules([]landlockPathRule{
		{Path: worktree, Access: landlockReadAccess},
		{Path: filepath.Join(worktree, ".git", "config"), Access: landlockReadAccess},
		{Path: filepath.Join(worktree, "missing"), Access: landlockReadAccess},
	}, func(rules ...landlock.Rule) error {
		assert.Len(t, rules, 1, "only the path that stats keeps a rule")
		return nil
	})
	require.NoError(t, err)
}

func TestLandlockCredentialFileTypes(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".env.file")
	hard := filepath.Join(dir, ".env.hard")
	link := filepath.Join(dir, ".env.link")
	folder := filepath.Join(dir, ".env.dir")
	missing := filepath.Join(dir, ".env.missing")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.NoError(t, os.WriteFile(hard, nil, 0o600))
	require.NoError(t, os.Link(hard, filepath.Join(dir, "alias")))
	unlisted := filepath.Join(dir, ".env.unlisted")
	require.NoError(t, os.WriteFile(unlisted, nil, 0o600))
	require.NoError(t, os.Symlink(unlisted, link))
	require.NoError(t, os.Mkdir(folder, 0o700))
	parentFile := filepath.Join(dir, "ordinary-file")
	require.NoError(t, os.WriteFile(parentFile, nil, 0o600))
	badParent := filepath.Join(parentFile, ".env.child")
	paths := []string{file, hard, link, folder, missing, badParent}
	wantReason := map[string]string{
		hard:      "2 hard links",
		link:      "path contains a symbolic link",
		folder:    "not a regular file",
		missing:   "no such file or directory",
		badParent: "not a directory",
	}
	p := newTestPolicy()
	p.Filesystem.AllowRead = paths
	ep, err := landlockTranslatePolicy(p, newLandlockABI(3), nil)
	require.NoError(t, err)
	entries := resolveDenyEntries(uint32(os.Getpid()), ep.DenyPaths)
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			rule := findRule(ep.FilesystemRules, path)
			require.NotNil(t, rule)
			assert.Equal(t, uint64(llsyscall.AccessFSReadFile), rule.Access)
			var warnings bytes.Buffer
			t.Cleanup(log.SwapGlobalForTest(&warnings))
			err := applyShimFilesystemRules([]landlockPathRule{*rule}, func(rules ...landlock.Rule) error {
				if path == file {
					require.Len(t, rules, 1)
					assert.Contains(t, fmt.Sprint(rules[0]), "/proc/self/fd/")
				} else {
					assert.Empty(t, rules)
				}
				return nil
			})
			require.NoError(t, err)
			if reason, skipped := wantReason[path]; skipped {
				assert.Contains(t, warnings.String(), `"level":"WARN"`)
				assert.Contains(t, warnings.String(), path)
				assert.Contains(t, warnings.String(), reason)
			} else {
				assert.Empty(t, warnings.String())
			}
			resolved := canonicalPath(uint32(os.Getpid()), "/", path, true)
			assert.Equal(t, path != file, isPathDenied(resolved, unix.O_RDONLY, entries))
		})
	}
	child := filepath.Join(folder, ".env.inner")
	require.NoError(t, os.WriteFile(child, nil, 0o600))
	p.Filesystem.AllowRead = []string{child}
	ep, err = landlockTranslatePolicy(p, newLandlockABI(3), nil)
	require.NoError(t, err)
	assert.Nil(t, findRule(ep.FilesystemRules, child))
	assert.True(t, isPathDenied(child, unix.O_RDONLY, ep.DenyPaths))
}
