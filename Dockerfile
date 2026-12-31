# Multi-stage hardened static build for sovereign-spend
FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN mkdir -p /var/lib/sovereign-spend && cargo build --locked --release --bin sovereign-spend && strip target/release/sovereign-spend

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder --chown=65532:65532 /var/lib/sovereign-spend /var/lib/sovereign-spend
COPY --from=builder /build/target/release/sovereign-spend /usr/local/bin/sovereign-spend
EXPOSE 8787 8788
ENTRYPOINT ["/usr/local/bin/sovereign-spend"]
CMD ["proxy", "--config", "/etc/sovereign-spend/policy.toml", "--db", "/var/lib/sovereign-spend/ledger.db", "--listen", "127.0.0.1:8787", "--admin-listen", "127.0.0.1:8788"]
