# Security and deployment boundaries

Sovereign Spend is suitable for controlled evaluation. No independent security audit, compliance certification or live payment verification is claimed.

## Public site

The static build copies an explicit list of local assets. The browser policy disables outbound fetch connections, embedding and form submission. The site generates drafts locally. A downloaded file or clipboard copy can contain the values you entered. Add sensitive values only on a trusted host. The JavaScript examples model a subset of runtime behaviour.

## Before a private pilot

- Restrict the HTTP proxy and MCP child to trusted workloads. The proxy accepts client-supplied identity headers. Put a trusted authenticating gateway in front of shared deployments, strip client identity headers and inject verified identities. Prevent direct upstream access if policy enforcement is required.
- Keep both ports private. The admin bearer token grants broad access. There is no multi-tenant isolation, role-based administration or built-in TLS. Use authenticated transport and separate access controls across hosts. Never expose the admin listener to the internet.
- Use a dedicated OS account, isolated network, restricted ledger directory and encrypted storage. Mount a signed policy and trusted public key. Keep the signing key offline. Rotate the admin token by replacing the service secret and restarting. Remove old access from operators and automation.
- Check provider destinations, webhook destinations and rates before signing. Disable unused providers. Run MCP children under least privilege with a deliberately restricted environment. Tool declarations and cost estimates can be inaccurate. Pinning alone cannot guarantee the behaviour of a child process.
- Reconcile reservations against upstream invoices. Inspect missing usage, stream disconnects and pending reviews. Enforce an independent provider limit. Treat sanitisation and secret scanning as additional checks with possible misses and false alarms.
- Test backups and restores using a SQLite-consistent snapshot. Archive checkpoints independently. A colocated hash chain alone cannot establish that the newest rows are present.
- Validate container permissions, network policy, load, failover and recovery on the intended host. Compose publishes ports on host loopback but listens on container interfaces. Keep untrusted containers off its network. Supply the required admin secret and signed configuration before startup.
- Keep the Lightning crate isolated until separately tested against your node, transport, network and reconciliation requirements. Never use real funds in automated examples.

## Incident handling

Isolate the workload and stop upstream access first. Use the private authenticated emergency freeze route to stop new requests. Preserve a consistent ledger snapshot, application logs and the last trusted checkpoint. Rotate affected credentials, reconcile actual upstream usage and verify policy signatures before unfreezing. Roll back the static site through a known-good deployment. For a private runtime rollback, validate ledger compatibility on a copy first.

## Reporting

Use GitHub private vulnerability reporting if enabled for this repository, or contact the maintainer privately. Include a redacted description, affected version and impact. Keep tokens, signing keys, customer prompts and production ledger files out of issues and attachments.
