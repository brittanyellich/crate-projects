FROM public.ecr.aws/docker/library/rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY docs/ docs/
COPY web/ web/
RUN cargo build --locked --release --bin crate-projects

FROM public.ecr.aws/docker/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install --yes --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/crate-projects /usr/local/bin/
COPY --chmod=0555 projects-entrypoint.sh /usr/local/bin/
USER 65532:65532
EXPOSE 8084
ENTRYPOINT ["/bin/sh", "/usr/local/bin/projects-entrypoint.sh"]
