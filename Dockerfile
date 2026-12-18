FROM rust:1.83-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
COPY openapi.yaml ./
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --uid 10001 arix \
    && mkdir -p /data && chown arix:arix /data
WORKDIR /app
COPY --from=builder /app/target/release/arix-v4 /usr/local/bin/arix-v4
COPY --from=builder /app/target/release/arix-decode /usr/local/bin/arix-decode
USER arix
ENV PORT=8080
ENV HOST=0.0.0.0
EXPOSE 8080
CMD ["/usr/local/bin/arix-v4"]
