# go: Tier 2 (experimental)

**Verification:** unit-level only

**What exists:** go.mod parse (block/inline, indirect), patching, Go proxy client (module-path escaping), `go test -json` parser. The `go` binary exists locally but no hermetic Go proxy is wired, so no `go` command was run by tests.

**Not verified / not done:** No end-to-end run; go.sum handling relies on `go mod tidy` which never ran.
