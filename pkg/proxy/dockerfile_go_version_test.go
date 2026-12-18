package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestDockerfileGolangBaseMatchesModuleDirective closes a silent drift
// between the Dockerfile's `FROM golang:X.Y...` base and the `go X.Y.Z`
// directive in the go.mod of the module it builds.
//
// The drift is not a build break: Go's default GOTOOLCHAIN=auto quietly
// downloads the required toolchain mid-build when go.mod declares a
// version newer than the installed one, so the pinned base is
// decorative — the real compiler arrives over the network at image-
// build time, unpinned by the Dockerfile. GOTOOLCHAIN=local flips the
// same situation into a hard refusal:
//
//	go: go.mod requires go >= 1.25.0 (running go 1.22; GOTOOLCHAIN=local)
//
// so a hardening pass that sets GOTOOLCHAIN=local anywhere in the
// future turns every Dockerfile with a stale base into a build break.
// This guard catches the drift at test time instead.
//
// Shape is enumerate-and-classify, not pin-a-literal (see
// feedback_set_difference_over_two_predicates on why a count match is
// weaker than an enumeration). The predicates:
//
//   - DISCOVERY: every file in the repo tree named `Dockerfile` or
//     `Dockerfile.*` that contains at least one `FROM golang:...`
//     line. A new Dockerfile added later is discovered without
//     editing this test. Non-golang bases (distroless, alpine
//     runtime stages) are ignored.
//
//   - RESOLUTION: for each Dockerfile, walk up from its directory to
//     find the nearest go.mod. All current Dockerfiles live at repo
//     root and resolve to the single root go.mod; a future per-
//     service module layout is handled by the same walk.
//
//   - ASSERTION: parse (major, minor) out of the base tag (accepts
//     `1.25`, `1.25.0`, `1.25-alpine`, `1.25@sha256:...`,
//     `1.25.0-alpine@sha256:...`); parse (major, minor) out of the
//     `go X.Y[.Z]` directive; fail if base is older than directive.
//
// Floor guards against the walk silently returning nothing. Two
// faces:
//
//  1. Zero Dockerfiles discovered — the walker or the name filter
//     broke, and a repo without Dockerfiles is one git move away
//     from a repo whose Dockerfile moved into a subdir the walker
//     skipped.
//  2. Zero `FROM golang:...` lines seen across all discovered
//     Dockerfiles — the FROM regex drifted, e.g. a new base image
//     tag format landed, and the parse-side predicate certifies
//     nothing.
//
// Both make the test fail loudly instead of reading green.
//
// Parse-only: docker is NOT invoked. The digest after `@sha256:...`
// is NOT validated against any registry — version-matching on the
// tag is what this guard enforces; the digest's job (supply-chain
// pin) is separate and lives in whatever the publish workflow uses
// to verify pulls.

var dockerfileNameRe = regexp.MustCompile(`^Dockerfile(\..+)?$`)

// Captures (major, minor) out of the tag after `golang:`. Accepts:
//
//	golang:1.25
//	golang:1.25.0
//	golang:1.25-alpine
//	golang:1.25.0-alpine
//	golang:1.25@sha256:<hex>
//	golang:1.25-alpine@sha256:<hex>
//	golang:1.25.0-bookworm@sha256:<hex>
//
// Anchored on word-start of `golang:` so `FROM mygolang:1.25` would
// not match — if someone switches to a mirror the switch is a
// conscious edit that should bump the guard with it.
var golangFromRe = regexp.MustCompile(`(?m)^FROM\s+golang:(\d+)\.(\d+)(?:\.\d+)?(?:-[A-Za-z0-9._]+)?(?:@sha256:[0-9a-f]{64})?\s`)

// `go X.Y` or `go X.Y.Z` at the start of a go.mod line.
var goModDirectiveRe = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)(?:\.\d+)?\s*$`)

type goVersion struct{ major, minor int }

func (v goVersion) String() string { return fmt.Sprintf("%d.%d", v.major, v.minor) }

func (a goVersion) olderThan(b goVersion) bool {
	if a.major != b.major {
		return a.major < b.major
	}
	return a.minor < b.minor
}

// nearestGoMod walks up from dir until it finds a go.mod, bounded.
// Returns the absolute path of the go.mod (not its directory).
func nearestGoMod(dir string) (string, bool) {
	for i := 0; i < 20; i++ {
		candidate := filepath.Join(dir, "go.mod")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
	return "", false
}

func parseGoModDirective(path string) (goVersion, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return goVersion{}, err
	}
	m := goModDirectiveRe.FindSubmatch(data)
	if m == nil {
		return goVersion{}, fmt.Errorf("%s: no `go X.Y` directive found", path)
	}
	maj, _ := strconv.Atoi(string(m[1]))
	min, _ := strconv.Atoi(string(m[2]))
	return goVersion{maj, min}, nil
}

type dockerfileFinding struct {
	path      string // repo-relative
	base      goVersion
	goMod     string // repo-relative
	directive goVersion
}

func TestDockerfileGolangBaseMatchesModuleDirective(t *testing.T) {
	repoRoot := findRepoRoot(t)

	var discovered []string
	err := filepath.Walk(repoRoot, func(path string, info os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if info.IsDir() {
			// Skip vendor/ and VCS/build dirs — a Dockerfile vendored
			// from a dependency isn't ours to enforce.
			name := info.Name()
			if path != repoRoot && (name == ".git" || name == "vendor" || name == "node_modules" || name == "bin") {
				return filepath.SkipDir
			}
			return nil
		}
		if dockerfileNameRe.MatchString(info.Name()) {
			discovered = append(discovered, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo root %q: %v", repoRoot, err)
	}

	if len(discovered) == 0 {
		t.Fatalf("found zero Dockerfiles under %s — walker or name filter broke; silent-no-op trap", repoRoot)
	}

	var findings []dockerfileFinding
	fromLineCount := 0

	for _, path := range discovered {
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			t.Fatalf("read %s: %v", path, rerr)
		}
		matches := golangFromRe.FindAllSubmatch(data, -1)
		if len(matches) == 0 {
			// Dockerfile without a golang base — e.g. a runtime-only
			// Dockerfile that FROMs distroless/alpine directly. Not
			// our concern here; skip without counting.
			continue
		}
		fromLineCount += len(matches)

		goMod, ok := nearestGoMod(filepath.Dir(path))
		if !ok {
			t.Fatalf("%s: no go.mod found walking up from %s; the Dockerfile builds a module but we cannot resolve which one", path, filepath.Dir(path))
		}
		directive, perr := parseGoModDirective(goMod)
		if perr != nil {
			t.Fatalf("%s: %v", path, perr)
		}

		relPath, _ := filepath.Rel(repoRoot, path)
		relGoMod, _ := filepath.Rel(repoRoot, goMod)

		for _, m := range matches {
			maj, _ := strconv.Atoi(string(m[1]))
			min, _ := strconv.Atoi(string(m[2]))
			findings = append(findings, dockerfileFinding{
				path:      relPath,
				base:      goVersion{maj, min},
				goMod:     relGoMod,
				directive: directive,
			})
		}
	}

	if fromLineCount == 0 {
		t.Fatalf("discovered %d Dockerfiles under %s but matched zero `FROM golang:...` lines — the FROM regex drifted; silent-no-op trap. discovered=%v", len(discovered), repoRoot, discovered)
	}

	// Known-member cross-check on the resolution side: the project's
	// root go.mod must parse. Without this, a silently-empty directive
	// parse would make every base look new-enough. Reaching this point
	// means at least one Dockerfile resolved its go.mod and returned a
	// non-zero directive (parseGoModDirective errors otherwise), so
	// the predicate fired — but assert anyway so the invariant is
	// legible in the test, not implicit.
	rootGoMod, ok := nearestGoMod(repoRoot)
	if !ok {
		t.Fatalf("no go.mod at repo root %s — project layout changed; this test's known-member assertion needs updating", repoRoot)
	}
	rootDirective, perr := parseGoModDirective(rootGoMod)
	if perr != nil {
		t.Fatalf("parse root go.mod directive: %v", perr)
	}
	if rootDirective.major == 0 {
		t.Fatalf("parsed root go.mod directive as major=0 (%s); go directive regex drifted", rootDirective)
	}

	var problems []string
	for _, f := range findings {
		if f.base.olderThan(f.directive) {
			problems = append(problems,
				fmt.Sprintf("%s: base=golang:%s is older than %s directive go=%s (the base is decorative; GOTOOLCHAIN=auto will silently download the required toolchain, GOTOOLCHAIN=local makes this a hard build refusal)",
					f.path, f.base, f.goMod, f.directive))
		}
	}

	if len(problems) > 0 {
		t.Fatalf("Dockerfile golang base older than module go directive:\n  %s", strings.Join(problems, "\n  "))
	}
}
