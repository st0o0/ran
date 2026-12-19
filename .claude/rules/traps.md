---
paths:
  - "internal/trap/**"
  - "internal/alert/**"
---

# Trap security rules

## Rules for traps (security checklist)

- A trap must never trust client-supplied identity. The alert IP is the socket peer. Header values (`X-Forwarded-For`, `X-Real-IP`) are logged only (`claimed_client_ip`).
- UDP traps must never alert: source addresses are spoofable. They log and emit metrics only, and the handler has no alerter field, so this holds structurally. UDP handling is rate limited before a goroutine is spawned.
- Every read is bounded: use `readLineLimited` for line input, cap any count or length before `make`, and use `fitsInt` for lengths decoded from 32-bit fields. Never size an allocation from client input.
- Raw TCP traps run on the shared skeleton in `internal/trap/tcpserver.go`: a trap embeds `*tcpServer` (built with `newTCPServer(proto, cfg, logger, m, limiter, alerter, t.handle)`) and only implements `handle(ctx, conn, sess)`. Do not copy `Start`/`Stop`/accept code into a trap. The skeleton enforces the checklist below: listening with PROXY protocol and accept backoff, `limiter.Acquire` before the goroutine is spawned, `wg.Add` before the spawn (ordered against `Stop` by a mutex), session creation with `Sensor` set, `ResolveSessionTimeout` deadline, start/end metrics, disconnect log, `safely` around accept dispatch and handler, and `context.AfterFunc` closing the connection when the context ends. `Stop(ctx)` closes the listener and all live connections, returns `ctx.Err()` if workers outlive `ctx`, and is idempotent. A handler never closes the connection itself, never sets the sensor, and must not wait on anything that ignores `ctx` or a closed connection.
- HTTP traps keep `http.Server` (sessions per connection via `ConnContext`/`ConnState`) and UDP traps keep `UDPTrap`; both follow the same `Stop(ctx)` contract and expose `Addr()`/`Ready()` for tests. `docker` and `kubernetes` embed `*HTTPTrap` and only replace the handler with `setHandler`; do not copy the connection plumbing.
- Wrap handlers, accept loops and packet handlers in `safely` so one panic does not stop all traps. Log volume of recovered panics is rate limited; the counter is not.
- A new TCP accept path must call the sensor shun check (`closeIfShunned` in `internal/trap/shun.go`, or `newShunListener` for `http.Server` based traps) after PROXY handling and before the limiter, so `RAN_SHUN` and the ignore list apply; never test the offender table directly.
- Sources in `RAN_IGNORE_IPS` are decided in `Sensor` (`Alert`, `SessionEnd`, `touchScan`): a new code path that classifies, tracks or reports a session must go through the sensor so the ignore check applies. Traps set the sensor with `sess.UseSensor` (never assign `sess.Sensor` directly), which adds the `ignored=true` log marker; UDP traps get the list through `withIgnore(cfg)`.
- Metric labels must come from a bounded set (protocol names), never from client data.
- Traps depend on the small `trap.Reporter` interface (Alert, SessionEnd), not on the sensor lifecycle. Use `setOutcome`/`isTimeout` for I/O errors, `Session.Cred` for plain username and password capture, and `cfg.ResolveSessionTimeout(proto)` for deadlines. Sessions carry a typed `alert.Transport`.
- HTTP sessions are keyed by the connection (`ConnContext`), never by `RemoteAddr`: under PROXY protocol the address is client controlled and can collide.
- Passwords are never sent to CrowdSec as event meta. Logging them is controlled by `RAN_LOG_PASSWORDS` (default `off`).
- With `RAN_PROXY_PROTOCOL` on, the PROXY header is required, handshakes are capped and time boxed. Only peers in `RAN_PROXY_TRUSTED` (mandatory, or the explicit `any`) may send a header; the socket peer is checked before the header is read (`proxyListener.acceptLoop`), never header content. Prefer a narrow list plus a firewall.
