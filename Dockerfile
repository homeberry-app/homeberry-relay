FROM rust:1-slim-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /data --create-home --shell /usr/sbin/nologin relay

WORKDIR /data
COPY --from=builder /app/target/release/prism-relay /usr/local/bin/prism-relay
RUN printf '#!/bin/sh\nset -e\ndata_dir="${RELAY_DATA_DIR:-/data}"\nmkdir -p "$data_dir"\nif [ "$(id -u)" = "0" ]; then\n  chown -R relay:relay "$data_dir"\n  exec setpriv --reuid=relay --regid=relay --clear-groups /usr/local/bin/prism-relay "$@"\nfi\nexec /usr/local/bin/prism-relay "$@"\n' > /usr/local/bin/entrypoint.sh \
    && chmod 0755 /usr/local/bin/entrypoint.sh

ENV RELAY_MANAGED=1 \
    RELAY_LISTEN=0.0.0.0:8443 \
    PORT=8080 \
    RELAY_DATA_DIR=/data

EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["serve-managed"]
