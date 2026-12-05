FROM rust:1.100.0-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY docs/ docs/
COPY web/ web/
RUN cargo build --locked --release --bin crate-projects

FROM debian:bookworm-slim
RUN apt-get update && apt-get install --yes --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/crate-projects /usr/local/bin/
COPY --chmod=0555 projects-entrypoint.sh /usr/local/bin/
USER 65532:65532
EXPOSE 8084
ENTRYPOINT ["/bin/sh", "/usr/local/bin/projects-entrypoint.sh"]
