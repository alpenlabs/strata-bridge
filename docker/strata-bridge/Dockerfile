# warning: run from repo root, NOT inside this dir
FROM --platform=linux/amd64 bridge-base:latest AS builder

ARG BRIDGE_FEATURES=""

# It's already in the builder but this is so docker knows when to rebuild this image
COPY bin/strata-bridge bin/strata-bridge
COPY bin/strata-bridge-dbtool bin/strata-bridge-dbtool

# Build bridge node
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/root/.cargo/git \
    --mount=type=cache,target=/app/target \
    cargo b -r -p strata-bridge ${BRIDGE_FEATURES}

# Build the db tool operators run before starting a new release
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/root/.cargo/git \
    --mount=type=cache,target=/app/target \
    cargo b -r -p strata-bridge-dbtool

RUN --mount=type=cache,target=/app/target cp /app/target/release/strata-bridge /app/strata-bridge \
    && cp /app/target/release/strata-bridge-dbtool /app/strata-bridge-dbtool

FROM --platform=linux/amd64 bridge-rt:latest AS runtime

# Copy the built binaries from the builder stage
COPY --from=builder /app/strata-bridge /usr/local/bin/strata-bridge
COPY --from=builder /app/strata-bridge-dbtool /usr/local/bin/strata-bridge-dbtool
COPY docker/strata-bridge/entrypoint.sh /usr/local/bin/entrypoint.sh

ENTRYPOINT ["sh", "/usr/local/bin/entrypoint.sh"]
