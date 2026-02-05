FROM rust:1.78-slim

# Minimal utilities (python3 for comparison script)
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /artifact
COPY . /artifact

# Pre-build to cache deps
RUN cargo build --workspace

CMD ["bash", "-lc", "./scripts/reproduce.sh"]
