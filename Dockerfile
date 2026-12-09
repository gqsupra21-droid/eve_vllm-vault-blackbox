FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
ENV PATH="/root/.cargo/bin:${PATH}"

RUN useradd --create-home --shell /bin/false vaultuser

WORKDIR /app
COPY --chown=vaultuser:vaultuser . /app

RUN clang++ -O3 -shared -fPIC -o /app/libguardian.so /app/vault_guardian.cpp \
    && cargo build --release \
    && cp /app/target/release/libvalidator.so /app/libvalidator.so \
    && chown vaultuser:vaultuser /app/libguardian.so /app/libvalidator.so

USER vaultuser

EXPOSE 5050 8090
ENTRYPOINT ["python3", "vault_gatekeeper.py", "--host", "127.0.0.1", "--port", "8090", "--require-native"]
