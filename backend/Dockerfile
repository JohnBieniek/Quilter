# Reviewed source remediation only. No build or application execution is authorized.
FROM ghcr.io/astral-sh/uv:0.13.17@sha256:8a8ced7a249d54afdfd379333702f195b60da67fed5c8889770fb02202ac6919 AS uv
FROM python:3.13.18-slim-trixie@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d AS os-patched
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"
# Exact signed-index artifacts; the transaction has no network access.
ADD --checksum=sha256:dd40c7d860e114b554160c0c2834b91dd2d8f01d0ed20c7c429621aee15dd3b0 https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/g/glibc/libc-bin_2.41-12+deb13u6_amd64.deb /tmp/os-patches/libc-bin.deb
ADD --checksum=sha256:e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_amd64.deb /tmp/os-patches/libc6.deb
ADD --checksum=sha256:23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb /tmp/os-patches/libzstd1.deb
ADD --checksum=sha256:0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb /tmp/os-patches/libssl3t64.deb
ADD --checksum=sha256:e525d011b6f9911b831260b9204e421c0fc1c3bf007b0070d4928ee7f7f4b890 https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/o/openssl/openssl_3.5.10-1~deb13u1_amd64.deb /tmp/os-patches/openssl.deb
ADD --checksum=sha256:15c713d20c7a6793d71cd1fc701410d4dd263ca4dd993361387dce1d48bb0bda https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/o/openssl/openssl-provider-legacy_3.5.10-1~deb13u1_amd64.deb /tmp/os-patches/openssl-provider-legacy.deb
RUN --network=none export DEBIAN_FRONTEND=noninteractive && \
    dpkg --unpack /tmp/os-patches/libc-bin.deb /tmp/os-patches/libc6.deb /tmp/os-patches/libzstd1.deb /tmp/os-patches/libssl3t64.deb /tmp/os-patches/openssl.deb /tmp/os-patches/openssl-provider-legacy.deb && \
    dpkg --configure --pending && \
    test -z "$(dpkg --audit)" && \
    test "$(dpkg-query -W -f='${Version}' libc-bin)" = '2.41-12+deb13u6' && \
    test "$(dpkg-query -W -f='${Version}' libc6)" = '2.41-12+deb13u6' && \
    test "$(dpkg-query -W -f='${Version}' libzstd1)" = '1.5.7+dfsg-1+deb13u1' && \
    test "$(dpkg-query -W -f='${Version}' libssl3t64)" = '3.5.10-1~deb13u1' && \
    test "$(dpkg-query -W -f='${Version}' openssl)" = '3.5.10-1~deb13u1' && \
    test "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" = '3.5.10-1~deb13u1' && \
    rm -rf /tmp/os-patches

FROM os-patched AS dependencies
# Accident guard only: approval must come from a completed evidence review.
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"

COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_CACHE_DIR=/tmp/uv-cache \
    UV_PYTHON_DOWNLOADS=never \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp
WORKDIR /app
RUN mkdir /opt/venv && chown 10001:10001 /app /opt/venv
COPY --chown=10001:10001 pyproject.toml uv.lock ./
USER 10001:10001
RUN uv sync --locked --no-build --no-dev

FROM os-patched AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_DEBUG=0 \
    HOME=/tmp
WORKDIR /app
COPY --from=dependencies /opt/venv /opt/venv
COPY main.py ./
COPY server/ ./server/
COPY tests/ ./tests/
USER 10001:10001
EXPOSE 8080
CMD ["/opt/venv/bin/flask", "--app", "main", "run", "--reload", "--no-debugger", "--without-threads", "--host", "0.0.0.0", "--port", "8080"]
