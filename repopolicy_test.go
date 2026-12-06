// Copyright 2026 Sergey Bezpalov
// SPDX-License-Identifier: Apache-2.0

package easywaf

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepoPolicyNoWindowsBinaries(t *testing.T) {
	if _, err := os.Stat(".git"); err == nil {
		// #nosec G204 -- fixed git command with no user input
		out, err := exec.Command("git", "ls-files").CombinedOutput()
		if err != nil {
			t.Fatalf("git ls-files: %v\n%s", err, strings.TrimSpace(string(out)))
		}
		for _, line := range strings.Split(string(out), "\n") {
			p := strings.TrimSpace(line)
			if p == "" {
				continue
			}
			lower := strings.ToLower(p)
			if strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".dll") {
				t.Errorf("tracked Windows binary must not be committed: %s", p)
			}
		}
	}

	entries, err := os.ReadDir("dist")
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("read dist/: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		lower := strings.ToLower(entry.Name())
		if strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".dll") {
			t.Errorf("Windows binary in dist/ must be removed: dist/%s", entry.Name())
		}
	}
}

func TestRepoPolicyLFLineEndings(t *testing.T) {
	repoRoot, err := os.OpenRoot(".")
	if err != nil {
		t.Fatalf("open repo root: %v", err)
	}
	defer func() {
		if closeErr := repoRoot.Close(); closeErr != nil {
			t.Errorf("close repo root: %v", closeErr)
		}
	}()

	roots := []struct {
		dir       string
		recursive bool
		match     func(rel string) bool
	}{
		{
			dir:       "scripts",
			recursive: true,
			match: func(rel string) bool {
				return strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".py")
			},
		},
		{
			dir:       filepath.Join("packaging", "deb"),
			recursive: false,
			match:     func(string) bool { return true },
		},
		{
			dir:       filepath.Join("packaging", "ovf"),
			recursive: true,
			match:     func(rel string) bool { return strings.HasSuffix(rel, ".sh") },
		},
		{
			dir:       ".github",
			recursive: true,
			match: func(rel string) bool {
				return strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml")
			},
		},
		{
			dir:       filepath.Join("internal", "haproxy", "testdata", "golden"),
			recursive: true,
			match:     func(string) bool { return true },
		},
		{
			dir:       filepath.Join("internal", "store", "migrations"),
			recursive: false,
			match:     func(rel string) bool { return strings.HasSuffix(rel, ".sql") },
		},
		{
			dir:       filepath.Join("internal", "ipbl"),
			recursive: false,
			match:     func(rel string) bool { return strings.HasSuffix(rel, ".pem") },
		},
		{
			dir:       filepath.Join("internal", "haproxy"),
			recursive: false,
			match:     func(rel string) bool { return strings.HasSuffix(rel, ".lua") },
		},
		{
			dir:       filepath.Join("packaging", "systemd"),
			recursive: false,
			match:     func(string) bool { return true },
		},
		{
			dir:       filepath.Join("packaging", "polkit"),
			recursive: false,
			match:     func(string) bool { return true },
		},
		{
			dir:       filepath.Join("packaging", "needrestart"),
			recursive: false,
			match:     func(string) bool { return true },
		},
		{
			dir:       "configs",
			recursive: true,
			match:     func(string) bool { return true },
		},
	}

	explicitLF := []string{
		"VERSION",
		"Makefile",
		".gitattributes",
		".editorconfig",
		filepath.Join("packaging", "nfpm.yaml"),
		filepath.Join("scripts", "testdata", "package-restart", "Dockerfile"),
	}
	for _, path := range explicitLF {
		data, err := repoRoot.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", filepath.ToSlash(path), err)
		}
		if bytes.IndexByte(data, '\r') >= 0 {
			t.Errorf("CRLF line ending in %s — save with Unix LF (.gitattributes)", filepath.ToSlash(path))
		}
	}

	for _, r := range roots {
		if _, err := repoRoot.Stat(r.dir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(r.dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if !r.recursive && path != r.dir {
					return filepath.SkipDir
				}
				return nil
			}
			rel := filepath.ToSlash(path)
			if !r.match(rel) {
				return nil
			}
			data, err := repoRoot.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.IndexByte(data, '\r') >= 0 {
				t.Errorf("CRLF line ending in %s — save with Unix LF (.gitattributes)", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", r.dir, err)
		}
	}
}

func TestRepoPolicyNoBOM(t *testing.T) {
	repoRoot, err := os.OpenRoot(".")
	if err != nil {
		t.Fatalf("open repo root: %v", err)
	}
	defer func() {
		if closeErr := repoRoot.Close(); closeErr != nil {
			t.Errorf("close repo root: %v", closeErr)
		}
	}()

	skipDirs := map[string]bool{
		".git":         true,
		".ai":          true,
		".antigravity": true,
		".claude":      true,
		".cursor":      true,
		".perplexity":  true,
		"dist":         true,
		"vendor":       true,
	}

	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != "." && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		data, err := repoRoot.ReadFile(path)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(path)
		switch {
		case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
			t.Errorf("UTF-8 BOM in %s — save without BOM", rel)
		case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
			t.Errorf("UTF-16 LE BOM in %s — save as UTF-8 without BOM", rel)
		case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
			t.Errorf("UTF-16 BE BOM in %s — save as UTF-8 without BOM", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository files for BOM: %v", err)
	}
}

func TestRepoPolicyGoSPDXHeaders(t *testing.T) {
	repoRoot, err := os.OpenRoot(".")
	if err != nil {
		t.Fatalf("open repo root: %v", err)
	}
	defer func() {
		if closeErr := repoRoot.Close(); closeErr != nil {
			t.Errorf("close repo root: %v", closeErr)
		}
	}()

	skipDirs := map[string]bool{
		".git":         true,
		".ai":          true,
		".antigravity": true,
		".claude":      true,
		".cursor":      true,
		".perplexity":  true,
		"dist":         true,
		"vendor":       true,
	}

	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != "." && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		data, err := repoRoot.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.SplitN(string(data), "\n", 6)
		header := strings.Join(lines[:min(5, len(lines))], "\n")
		if !strings.Contains(header, "SPDX-License-Identifier: Apache-2.0") {
			t.Errorf("missing SPDX-License-Identifier: Apache-2.0 header in %s", filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository Go files: %v", err)
	}
}

func TestRepoPolicyVersionDocs(t *testing.T) {
	v := Version()
	if v == "" {
		t.Fatal("VERSION is empty")
	}

	checks := []struct {
		file     string
		expected string
	}{
		{"AGENTS.md", "- **Версия:** `" + v + "`"},
		{"CHANGELOG.md", "- **VERSION** is `" + v + "` on `main`"},
		{"docs/ARCHITECTURE.md", "aligned with root [`VERSION`](../VERSION) (**" + v + "**)"},
		{"docs/DEPLOYMENT.md", "root [`VERSION`](../VERSION) (**" + v + "**)"},
		{"docs/IMPLEMENTATION_STATUS.md", "**Current VERSION:** " + v},
		{"docs/OPERATIONS.md", "[`VERSION`](../VERSION) — **" + v + "**"},
		{"docs/QUICKSTART.md", "[`VERSION`](../VERSION) in the repo (**" + v + "**)"},
		{"docs/QUICKSTART.ru.md", "Переведено с " + v + "."},
		{"docs/QUICKSTART.ru.md", "[`VERSION`](../VERSION) в корне репозитория (**" + v + "**)"},
		{"docs/SECURITY.md", "[`VERSION`](../VERSION) (**" + v + "**)"},
		{"docs/SECURITY.ru.md", "Переведено с " + v + "."},
		{"docs/SECURITY.ru.md", "[`VERSION`](../VERSION) (**" + v + "**)"},
		{"docs/TROUBLESHOOTING.md", "tree version **" + v + "**"},
		{"docs/TROUBLESHOOTING.ru.md", "Переведено с " + v + "."},
		{"docs/TROUBLESHOOTING.ru.md", "версии дерева **" + v + "**"},
	}

	for _, c := range checks {
		// #nosec G304 -- fixed allowlist of tracked documentation files
		data, err := os.ReadFile(filepath.FromSlash(c.file))
		if err != nil {
			t.Errorf("read %s: %v", c.file, err)
			continue
		}
		if !strings.Contains(string(data), c.expected) {
			t.Errorf("%s does not contain expected version marker: %s", c.file, c.expected)
		}
	}
}
