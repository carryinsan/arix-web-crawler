FROM rust:1.91-slim-bookworm AS builder
ARG CARGO_FEATURES=""
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       cmake make clang libclang-dev pkg-config perl g++ ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
COPY openapi.yaml ./
RUN if [ -n "$CARGO_FEATURES" ]; then \
      cargo build --release --locked --features "$CARGO_FEATURES"; \
    else \
      cargo build --release --locked; \
    fi

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --uid 10001 arix \
    && mkdir -p /data && chown arix:arix /data
WORKDIR /app
COPY --from=builder /app/target/release/arix-v4 /usr/local/bin/arix-v4
COPY --from=builder /app/target/release/arix-decode /usr/local/bin/arix-decode
USER arix
ENV PORT=8080
ENV HOST=0.0.0.0
ENV ARIX_MAX_CRAWL_PAGES=180
EXPOSE 8080
CMD ["/usr/local/bin/arix-v4"]
