<div align="center">
  <img src="web/assets/mark.svg" width="60" alt="">
  <h1>Sovereign Spend</h1>
  <p><strong>Give AI agents a shared budget. See which requests fit before they run.</strong></p>
  <p>
    <a href="https://sovereign-spend.vercel.app/">Open simulator</a> ·
    <a href="https://sovereign-spend.vercel.app/media/launch.mp4">Launch film (52s)</a> ·
    <a href="https://sovereign-spend.vercel.app/media/walkthrough.mp4">Guided tour (56s)</a> ·
    <a href="#private-setup">Self-host</a>
  </p>
  <a href="https://github.com/SativusCrocus/Sovereign-Spend/actions/workflows/ci.yml"><img src="https://github.com/SativusCrocus/Sovereign-Spend/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <p>Rust · SQLite WAL · HTTP/SSE · MCP stdio · Apache 2.0</p>
</div>

[![Sovereign Spend simulator showing a ten-dollar budget, five reservations and five blocked requests](docs/simulator.png)](https://sovereign-spend.vercel.app/)

[Agent discovery card](https://sovereign-spend.vercel.app/.well-known/agent.json) · [llms.txt](https://sovereign-spend.vercel.app/llms.txt) · [Copy the grant and security review summary](https://sovereign-spend.vercel.app/#review)

## Try a budget in one minute

Ten agents request $2 each. With $10 available, five requests fit. Open **Blocked → Agent 06** to see the remaining balance. Raise the limit to $14 and two more requests fit. Export the filtered CSV or choose **Use in policy builder** to transfer the daily and per-call limits.

| Workspace | What you can do |
| --- | --- |
| [Simulator](https://sovereign-spend.vercel.app/#simulator) | Model one request per agent in order using integer cents and a shared daily limit. |
| [Policy builder](https://sovereign-spend.vercel.app/#policy) | Set USD caps, request limits, an optional agent quota, outbound filtering, MCP controls and allowed origins. Export an unsigned TOML draft. |
| [Test lab](https://sovereign-spend.vercel.app/#lab) | Compare a sample tool manifest and inspect a memo for selected hidden instructions. |
| [Architecture](https://sovereign-spend.vercel.app/#architecture) | Play, pause or step through the HTTP and MCP paths. |

The hosted site runs those examples in the browser. It has no connection to a live proxy, admin API, billing system or wallet. Keep credentials, webhook secrets and real customer data off the public page.

## How a request moves

[![Animated HTTP flow from agent to policy checks, SQLite reservation, provider, settlement and the private admin plane](docs/flow.svg)](https://sovereign-spend.vercel.app/#architecture)

1. A trusted client sends a request to the local proxy. The proxy checks freezes, rates, content, models and repeated calls.
2. SQLite serialises reservations in an immediate transaction. A call outside the configured budget returns HTTP 402. A reused idempotency key returns 409.
3. The proxy forwards an admitted request to an allowed provider. JSON or SSE usage updates the ledger. Missing usage falls back to the reservation.
4. The operator can inspect the hash chain and retain signed checkpoints separately. The private API also handles approvals, emergency freezes and signed policy reloads.

**Estimates matter.** A reservation uses configured model rates and an estimated token count. Actual provider charges can exceed it. Review rate assumptions in [policy.rs](crates/sovereign-spend/src/policy.rs) and reconcile with provider records. Enforce independent provider spending controls where available.

### What approval means

| Path | When the threshold applies | What a decision does |
| --- | --- | --- |
| HTTP | At settlement, after the upstream call | Records the review and preserves incurred usage even if denied. |
| MCP | Before dispatch, using an estimated cost | Holds the request and returns a review ID. A decision releases the hold. It never runs a tool automatically. |

For MCP, run the wrapper and admin service with the same ledger path. A pinned tool must appear in a verified tool list before use. Generate initial pins with `sovereign-spend init --output pins.toml --server-id example -- <trusted-command>` in an isolated environment. Review and merge the hashes before signing. The command starts a real child process. A blank pin list blocks tools when pinning is on.

## Private setup

Use a current stable Rust toolchain, a C build toolchain for bundled SQLite, Python 3 for integration tests and OpenSSL for the example token. Work on an isolated host. The example starts a local service for evaluation.

```bash
git clone https://github.com/SativusCrocus/Sovereign-Spend.git
cd Sovereign-Spend
cargo test --locked --workspace
cargo build --release --locked --workspace
export PATH="$PWD/target/release:$PATH"

umask 077
mkdir -p "$HOME/.sovereign-spend"
cd "$HOME/.sovereign-spend"
sovereign-spend init --output policy.toml
```

Review the generated policy or place a reviewed builder export in its place. Check provider origins, pricing, per-agent rules, the local fallback and tool pins. The builder defaults to blocking repeat loops and detected outbound secrets. CLI defaults differ. To sign and start a new local instance, run the following once.

```bash
sovereign-spend keygen
sovereign-spend sign-policy
sovereign-spend verify-policy
export SOVEREIGN_ADMIN_TOKEN="$(openssl rand -hex 32)"
sovereign-spend proxy --config policy.toml --policy-pubkey policy.pub --db ledger.db
```

Keep the secret key in a separate signing environment for deployment. Only the public key, policy and detached signature belong on the runtime host. Provide the admin token through a secret manager. Reuse it in authorised operator sessions. The CLI refuses missing or short tokens and key generation refuses to overwrite existing keys.

## Operations

| Local interface | Purpose |
| --- | --- |
| `127.0.0.1:8787` | Health and provider-compatible POST routes at `/v1/chat/completions` and `/v1/messages`. Limit access to trusted workloads. |
| `127.0.0.1:8788` | Every route requires a bearer token, including health, metrics, ledger, approvals and emergency controls. |
| `stdio` | Run `sovereign-spend mcp-wrap --policy-pubkey policy.pub --server-id example -- <trusted-command>` from the private working directory. |

From the repository root, use `python3 scripts/spend_admin.py status` to inspect the local ledger. After installing an updated policy and signature, use `python3 scripts/spend_admin.py reload`. These commands read the token from the environment and contact only the local admin port.

From the private working directory, check the ledger and create an external audit checkpoint.

```bash
sovereign-spend verify-ledger --db ledger.db
sovereign-spend checkpoint --db ledger.db --secret policy.key --output checkpoint.json
sovereign-spend verify-checkpoint --db ledger.db --checkpoint checkpoint.json --public policy.pub
sovereign-spend export --format jsonl --db ledger.db --output ledger.jsonl
```

Use a protected snapshot on the signing host for checkpoints. Retain the checkpoint outside the ledger host. See [security and deployment boundaries](SECURITY.md) before any pilot.

## Repository map

| Path | Responsibility |
| --- | --- |
| [sovereign-spend](crates/sovereign-spend) | Rust proxy, policy verification, SQLite ledger, checks, metrics and command line. |
| [ldk-spendguard](crates/ldk-spendguard) | Separate Lightning integration library with spend caveats, interceptor, policy hooks and a durable outbox. Requires its own integration and validation. |
| [web](web) | Static, dependency-free browser application with locally served fonts and video. |
| [scripts](scripts) | Public asset allowlist, operator utility, signed reload smoke test, browser tests and walkthrough recorder. |
| [deployment](deploy) | systemd unit. The root Dockerfile and Compose file provide an alternative private installation template. |

## Development

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
node scripts/build.mjs
python3 -m http.server 8080 --bind 127.0.0.1 --directory public
```

The Vercel build publishes only the files listed in [build.mjs](scripts/build.mjs). The [CI workflow](.github/workflows/ci.yml) checks Rust, a signed local proxy, Chrome layouts, media playback, exports and unsafe input. A push whose message includes `[record]` also captures the browser tour.

[Apache License 2.0](LICENSE) · [Inter font licence](web/assets/OFL.txt)

## Verify a signed rate card offline

The [Node 24 adapter](web/check-v1.mjs) shares an [input contract](web/protocol.json) with the other runtime. Use `node web/check-v1.mjs trust.json < signed.json` or import `verifyRate`. Run `node --test verify-protocol.mjs` for a complete example with ephemeral keys.

Keep the PEM public key, exact provider, model and minimum sequence in trusted configuration. Supply a separate document containing `card` and `signature`. Issue times and expiry are Unix seconds. Use positive integer micro-USD per million uncached tokens, at most 24 hours of validity and an increasing revision. Pin and advance the minimum revision outside this stateless verifier. The host must check issuer authority and recheck expiry before use.

The output maps two fields for operator review. Existing cache rates, signed policy requirements and spending controls stay in force. This helper does not update either Rust process, attest provider prices, start a hosted feed or authorise Lightning payments.
