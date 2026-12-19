# rán

Single-binary honeypot sensor. Emulates 40 network services, captures credentials and payloads as structured JSON, pushes classified alerts to CrowdSec. Published as `ghcr.io/st0o0/ran`.

## Architecture

```
cmd/ran/              Entry point, signal handling, subcommands (check-config, crowdsec-profile)
internal/
  config/             RAN_ env vars, trap selection, banner/HTTP fixture parsing, settings register
  trap/               Protocol handlers (40 traps), shared TCP skeleton (tcpserver.go),
                      session lifecycle, shun check (shun.go), rate limiter, PROXY protocol
  alert/              CrowdSec LAPI client, alert builder, cooldown,
                      sensor (classification, ignore list, shun table)
  crowdsecprofile/    Shipped profiles.yaml for CrowdSec, pinned image tag for integration test
  fingerprint/        Append-only banner tables, HMAC-based selection
  metrics/            Prometheus /metrics endpoint (ran_ prefix), /healthz
  tools/              docgen (generates docs/traps.generated.md, settings.json, etc.),
                      configwasm (WebAssembly build for docs config builder)
docs/                 VitePress documentation site (deployed to GitHub Pages)
```

## Build

```bash
go build -o ran ./cmd/ran
go test ./...
go vet ./...
golangci-lint run
```

## Conventions

- Go 1.27+, pure Go, no CGO
- Conventional commits: feat/fix/perf/docs/chore/refactor/test/ci/build/deps
- commitlint enforced, release-please for versioning
- golangci-lint v2, hadolint for Dockerfile
- All env vars prefixed with `RAN_`
- Structured logging via log/slog (JSON or text)
- Metric names prefixed with `ran_`
- Errors wrapped with `fmt.Errorf` and `%w`
- English only in code, comments, docs and commit messages. No em dashes (use `--`).
- No real IP addresses or personal domains in code, tests or docs. Test addresses: use well-known public addresses (for example `8.8.8.8`, `1.1.1.1`, `2606:4700:4700::1111`). Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) are on the alert denylist and are rejected by the CrowdSec sink (pipeline stage `invalid`), so do not use them where an alert must be accepted.

## Deployment

Single static binary, ~8 MB scratch image. Published as `ghcr.io/st0o0/ran`. Deployed via compose in homelab-infra. Docs site at https://ran.st0o0.net/ (VitePress, GitHub Pages).

## Security-sensitive areas

- `internal/trap/` - protocol handlers, bounded reads, alert identity from socket peer
- `internal/alert/` - CrowdSec LAPI client, alert classification
- `internal/trap/tcpserver.go` - shared TCP skeleton, session lifecycle, shun check
- `internal/config/` - input validation, banner and HTTP fixture parsing
- `internal/fingerprint/` - append-only banner tables (golden selection pinned by test)

## Verification

- The host may have no C compiler. Run the race detector in Docker: `golang:1.27` (matches `go.mod`; CI reads the version from `go.mod`; the Dockerfile builder uses `golang:1.27-alpine`), repo copied or mounted, `go test -race ./...`.
- The `internal/trap` suite takes about 5 to 10 seconds (it was about two minutes before the shared TCP skeleton, when shutdown waited for idle clients). Start traps in tests on port 0 with `serveTrap`/`startTrap` (`startup_test.go`) instead of picking a port and sleeping; mark tests `t.Parallel()` unless they touch package-level state.
- Lint with the pinned image `golangci/golangci-lint:v2.15.0` and the repo config. Compare against `git archive HEAD` so only new findings count.
- Fuzz targets (run at least 60 seconds after touching the matching parser, CI runs each for 20 seconds): `FuzzRedisCommand`, `FuzzBERReadElement`, `FuzzParseV1V2`, `FuzzParseNTLMSSPAuth`, `FuzzReadPgStartup`, `FuzzParseTDSLogin7`, `FuzzParseDNSName`, `FuzzParseMQTTConnect`, `FuzzReadTNSPacket`, `FuzzReadMySQLPacket`, `FuzzReadMQTTVarInt`, `FuzzHTTPMatchers`, `FuzzParseClientHello`, `FuzzParseKexInit`, `FuzzReadMongoMessage`, `FuzzParseDockerBody`, `FuzzFormCommand`, `FuzzTelnetIAC`, `FuzzReadADBPacket`, `FuzzParseModbusPDU`, `FuzzSniffProtocol`, `FuzzParseJSONRPC`, `FuzzParseS7`, `FuzzParseENIP`, `FuzzParseIPP`, `FuzzReadPJL` (the last twenty-four live in `internal/trap/fuzz_test.go` and share a "must not panic, output bounded by input" contract; `FuzzSniffProtocol` also requires the label to come from the fixed set), `FuzzParseBannerServices` (`internal/config/banner_test.go`: no panic, every accepted service within the limits) and `FuzzParseHTTPFixtures` (`internal/config/httpfixtures_test.go`: no panic, accepted entries within the count, path, status, header and body limits). Run one with `go test -run=^$ -fuzz=^FuzzName$ -fuzztime=60s ./internal/trap/` (for `FuzzParseBannerServices` and `FuzzParseHTTPFixtures` use `./internal/config/`).
- `FuzzParseIgnoreList` (`internal/config/ignore_test.go`) covers the `RAN_IGNORE_IPS` parser: run it for 60 seconds after touching it (`go test -run=^$ -fuzz=^FuzzParseIgnoreList$ -fuzztime=60s ./internal/config/`).
- CrowdSec integration test (build tag `crowdsec`, needs Docker, skipped without `RAN_CROWDSEC_IT`): `RAN_CROWDSEC_IT=1 go test -tags crowdsec ./internal/alert/ -run CrowdSecIntegration -count=1 -v` (about 10 seconds plus the image pull; on Git Bash for Windows add `MSYS_NO_PATHCONV=1`). It starts the pinned image (`crowdsecprofile.TestedImage`, tag and digest, bumped by renovate through the regex manager in `renovate.json`) as LAPI only with the shipped `internal/crowdsecprofile/profiles.yaml`, registers machine and bouncer through the image environment variables, pushes through the real `CrowdSecAlerter` and checks scan and attack bans, the 1h/3h/9h/27h/81h/168h escalation with the cap renewing the ban, no decision for `probe` (also behind a generic `Remediation == true` profile) and for an allowlisted IP. Run `go vet -tags crowdsec ./internal/alert/` as well; CI runs the test in `.github/workflows/crowdsec-it.yml` (pull requests touching `internal/alert` or `internal/crowdsecprofile`, weekly, on demand). After editing `profiles.yaml` run `go run ./internal/tools/docgen`; the container facts are in `openspec/changes/archive/2026-10-25-crowdsec-integration/design.md`.
- Also run `go vet` and `go build` for `GOARCH=386`, because some length checks depend on the size of `int`. Run `openspec validate --all` after touching `openspec/`. `ran check-config` validates an environment without starting traps.
- Docs site (VitePress, `docs/`): build with `cd docs && pnpm install --frozen-lockfile && pnpm run build` (dead links fail the build; CI runs it on every pull request and push to `main`, the release workflow deploys it to GitHub Pages, site base `/`). `docs/traps.generated.md` is generated from `config.DefaultPorts` and `config.AddresslessTraps`: after changing a trap run `go run ./internal/tools/docgen`; `TestGeneratedTrapTableIsCurrent` fails on drift. Never edit the generated files by hand: `docs/traps.generated.md`, `docs/crowdsec-profile.generated.md`, `docs/data/settings.generated.json` and `docs/data/builder-cases.json` all come from `go run ./internal/tools/docgen`.
- Config builder (`docs/builder.md`, UI in `docs/.vitepress/theme/builder/`): a new `RAN_*` variable needs an entry in `config.Settings` (`internal/config/settings.go`), then run `go run ./internal/tools/docgen` to regenerate `docs/data/settings.generated.json` (never edit it by hand). The register only describes the form (group, default, summary, enum). The rules are not duplicated in TypeScript: the page runs the sensor's own `config.Diagnose` (`Load` plus `Config.Warnings`) compiled to WebAssembly (`internal/tools/configwasm`, built into `docs/public/` by `docs/scripts/build-wasm.mjs`, which `pnpm dev`, `pnpm test` and `pnpm build` run first and which needs a Go toolchain). `Load` reports the first error only, so the page shows one error at a time. A new startup warning belongs in `Config.Warnings` so `check-config` and the page stay identical. The shared vectors in `docs/data/builder-cases.json` are replayed by Go against `Load` and by `cd docs && pnpm test` against the WebAssembly build; CI runs the tests before the docs build.
- Contract tests: `internal/config/contract_test.go` fails when README and config disagree on `RAN_*` variables (document every new variable in the README; per-trap variables are covered by the `RAN_<PROTO>_...` rows), and `internal/trap/registry_test.go` fails when `config.DefaultPorts`, `config.ValidTraps` and `trap.Registry` differ. A new trap needs entries in all three. A trap without a default port (`catchall`, `banner`) goes into `config.AddresslessTraps` (name to required address variable) instead of `DefaultPorts`; the registry test requires the two sets to be disjoint and together equal to `ValidTraps` and `trap.Registry`. The contract tests read the README plus every Markdown page under `docs/` (not `node_modules` or `.vitepress`), so a variable may be documented on the site instead of the README.
- Banner tables in `internal/fingerprint` are append only: never insert, reorder or edit selected entries in place, because that changes the banners of existing instances on upgrade. Selection scores each entry by its key (HMAC based), and `TestGoldenSelection` pins the result for fixed seeds; update it only on purpose.
- Tests that touch package-level state (for example `panicLog`) must swap in a fresh instance and restore it, otherwise `-count=N` runs become flaky. Log buffers that goroutines write to must be mutex guarded (`syncBuffer`, `lockedBuffer`). Time-dependent code takes an injectable clock.

## Area guides

Area-specific rules live in `.claude/rules/`. Claude Code loads a file automatically when it
reads or edits a matching path; every other agent reads the matching file before working in that area.

| Working on | Read |
|------------|------|
| Writing or changing a trap, session lifecycle, shun check, PROXY protocol, alert identity | `traps.md` |
| CrowdSec alerter, profiles, decisions, the integration test | `crowdsec.md` |

## Known follow-ups

The planned work, its order and the rejected ideas live in `todo.md`. Keep it in sync with `openspec/changes/`. The items below are small leftovers that are not yet in a change.

- Weak-yield traps (mssql, mqtt, memcached, adb, minecraft, elasticsearch) are candidates for removal once breadth based scan detection has produced real numbers; decide with data.
