# Contributing to h1ctl

This guide covers the development setup, the checks every change must pass, and what a pull request needs.

Report security problems privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Set up

You need these tools:

- Go 1.26 or later. CI tests Go 1.26.x and 1.27.x.
- GNU make.
- git.
- A C toolchain for `make race`, because the Go race detector needs cgo. Release builds do not need one.

Install the linters. CI pins staticcheck to this version and runs the latest govulncheck:

```sh
go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
```

Clone the repository and build it:

```sh
git clone https://github.com/Aero123421/h1ctl.git
cd h1ctl
make build
./bin/h1ctl version
```

## Make targets

Run `make` to list the targets.

| Target | What it does |
|---|---|
| `make build` | Builds `bin/h1ctl` with `CGO_ENABLED=0`, `-trimpath`, and the version from `git describe`. |
| `make test` | Runs `go test ./...`. |
| `make race` | Runs `go test -race ./...`. |
| `make fuzz` | Runs `FuzzSanitize`, `FuzzPolicyEval`, and `FuzzAuditChain` for `FUZZTIME` each. The default is `10s`. |
| `make lint` | Fails on any file that `gofmt -l` lists, then runs `go vet` and `staticcheck`. |
| `make vuln` | Runs `govulncheck ./...`. |
| `make cross-build` | Builds the six release targets into `dist/`. |
| `make snapshot-update` | Regenerates the TUI golden files. |
| `make docs` | Regenerates the generated tables in `README.md`. |
| `make check` | Runs `lint`, `test`, and `vuln`. |
| `make verify` | Runs the full release gate: race tests, a 5-second `FuzzSanitize` run, `go vet`, `staticcheck`, `govulncheck`, the cross-build and a smoke test of `bin/h1ctl`. |
| `make release-snapshot` | Builds a local release into `dist/` with GoReleaser. It skips signing and SBOMs. |
| `make clean` | Removes `bin/` and `dist/`. |

Run a fuzz target for longer before you change the sanitizer, the policy engine, or the audit log:

```sh
make fuzz FUZZTIME=5m
```

If a fuzz run fails, Go saves the input under `testdata/fuzz/`. Commit that file with your fix so the case stays in the test suite.

## Tests

Before you open a pull request, run `make check` and `make race`. Before a release, run `make verify`.

Tests follow these rules:

- Test behavior through the package's public API. Use concrete inputs and expected values that come from the requirement, not values computed by the code under test.
- Never touch the real OS keychain, the real config directory, or the network. Use an in-memory keyring, `t.TempDir()`, and `httptest`.
- Never sleep for real. Inject the clock or the sleeper.
- Use table-driven tests where they make the cases easier to read.

### TUI golden files

The TUI tests compare rendered screens with golden files at 80x24 and 120x40, with `NO_COLOR`, with ASCII borders, and in English and Japanese. After an intended change to the TUI, regenerate the golden files and review the diff:

```sh
make snapshot-update
git diff -- internal/tui/testdata
```

### README tables

The tool table and the keybinding table in `README.md` are generated from `internal/tools` and `internal/tui/keys.go`. A test fails when they drift. Do not edit the text between the `BEGIN GENERATED` and `END GENERATED` markers by hand. Regenerate it instead:

```sh
make docs
```

## Pull requests

- Keep each pull request small and focused on one change.
- Add or update tests for every behavior change.
- Keep `gofmt`, `go vet`, and `staticcheck` clean. CI runs all three.
- Do not add a dependency without discussing it in an issue first. Every dependency becomes part of a tool that holds API credentials.
- Production code must build with `CGO_ENABLED=0`.
- Flag security-sensitive changes in the pull request description. These include changes to `internal/policy`, `internal/config`, `internal/filelock`, `internal/sanitize`, `internal/audit`, `internal/tty`, and `internal/h1api`, and changes to the workflows or the release configuration. Explain how the change affects the [threat model](README.md#threat-model).
- Use a conventional commit title: `type(scope): subject`. For example, `fix(sanitize): escape U+2028`. The changelog groups releases by these titles.

## Release

A maintainer pushes a `v*` tag. The release workflow first runs a `verify` job on the tagged commit: `go test -race ./...`, `make lint`, and `govulncheck`. Only when it passes does the `goreleaser` job build the archives with GoReleaser, generate SBOMs, sign `checksums.txt` with keyless cosign, record build provenance, and update the Homebrew tap and the Scoop bucket. Both jobs use exactly Go 1.27.4, so a rebuild of a tag produces the same binaries.

GoReleaser creates the GitHub release as a draft. The workflow publishes it only after the build provenance attestation exists, so a published release always has provenance. GoReleaser still updates the Homebrew tap and the Scoop bucket during its own run, before that step. Until the draft is published, which is normally a few seconds later, their download links return 404. If the attestation step fails, publish the draft yourself with `gh release edit <tag> --draft=false`, or revert the tap and bucket commits.

The tap and bucket updates need a `TAP_GITHUB_TOKEN` secret that can write to `Aero123421/homebrew-tap` and `Aero123421/scoop-bucket`. Without the secret, the release still succeeds: GoReleaser writes the cask and the Scoop manifest only to `dist/` and skips both uploads.

## Record the demo

`demo.tape` records `demo.gif` with [VHS](https://github.com/charmbracelet/vhs). The tape saves a real config change, so record it in a throwaway VM or user account. The comments at the top of the file give the details.

```sh
vhs demo.tape
```
