package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Text that can leave the terminal must be ASCII: JSON values, Markdown,
// HTTP bodies, log lines and the files that pmg writes. A glyph inside that
// text breaks a reader that does not decode UTF-8 and a grep for the plain
// word. Terminal chrome stays allowed. A literal that holds only glyphs and
// format verbs, such as "✓" or "%s — %s\n", has no message text. The files
// in glyphFiles mix glyphs and text on purpose.
var glyphFiles = map[string]string{
	"internal/ui/exit.go":            "the exit notes print only to the terminal of the wrapped command",
	"test/acceptance/report/main.go": "the acceptance report keeps its status icons",
}

var formatVerb = regexp.MustCompile(`%[-+# 0]*(\[\d+\])?\d*(\.\d+)?[a-zA-Z%]`)

func TestMessageTextIsASCII(t *testing.T) {
	fset := token.NewFileSet()
	var found []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "testdata", "examples":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if _, ok := glyphFiles[filepath.ToSlash(path)]; ok {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(lit.Value)
			if err == nil && isMessageWithGlyph(value) {
				found = append(found, fset.Position(lit.Pos()).String()+": "+value)
			}
			return true
		})
		return nil
	})
	require.NoError(t, err)
	assert.Empty(t, found, "message text must be ASCII. Put a glyph in a literal of its own, or use ASCII")
}

func TestShippedFilesAreASCII(t *testing.T) {
	files := []string{"config/config.template.yml"}
	for _, pattern := range []string{"sandbox/presets/*.yml", "sandbox/profiles/*.yml"} {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		files = append(files, matches...)
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		for i, line := range strings.Split(string(data), "\n") {
			assert.False(t, hasNonASCII(line), "%s:%d is not ASCII: %s", path, i+1, line)
		}
	}
}

func isMessageWithGlyph(s string) bool {
	if !hasNonASCII(s) {
		return false
	}
	return strings.IndexFunc(formatVerb.ReplaceAllString(s, ""), func(r rune) bool {
		return r < unicode.MaxASCII && unicode.IsLetter(r)
	}) >= 0
}

func hasNonASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) >= 0
}
