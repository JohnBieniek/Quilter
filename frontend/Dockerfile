# Reviewed source remediation only. No build or application execution is authorized.
FROM node:24.24.0-bookworm-slim@sha256:987aaf3d2df4ec9686fff519d7a4f88b30843b1eed8576c14a045db49fcced96 AS os-patched
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"
# Exact signed-index artifacts; the transaction has no network access.
ADD --checksum=sha256:3459e7cff90df2252857d38839cd19260b770e92dacca5696a8be4833a726a5f https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/g/glibc/libc-bin_2.36-9+deb12u15_amd64.deb /tmp/os-patches/libc-bin.deb
ADD --checksum=sha256:292f3899f35d62b04d97a519d099ed474bcf8208b4c2a367a80ed577810c2064 https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/g/glibc/libc6_2.36-9+deb12u15_amd64.deb /tmp/os-patches/libc6.deb
ADD --checksum=sha256:67dc1ee693e5c22b1a2be2bb70d8244b040836ce3f5dd79e006f7806bc3d9f1c https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/libz/libzstd/libzstd1_1.5.4+dfsg2-5+deb12u1_amd64.deb /tmp/os-patches/libzstd1.deb
RUN --network=none export DEBIAN_FRONTEND=noninteractive && \
    dpkg --unpack /tmp/os-patches/libc-bin.deb /tmp/os-patches/libc6.deb /tmp/os-patches/libzstd1.deb && \
    dpkg --configure --pending && \
    test -z "$(dpkg --audit)" && \
    test "$(dpkg-query -W -f='${Version}' libc-bin)" = '2.36-9+deb12u15' && \
    test "$(dpkg-query -W -f='${Version}' libc6)" = '2.36-9+deb12u15' && \
    test "$(dpkg-query -W -f='${Version}' libzstd1)" = '1.5.4+dfsg2-5+deb12u1' && \
    rm -rf /tmp/os-patches

FROM os-patched AS dependencies
# Accident guard only: approval must come from a completed evidence review.
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"

# Remove all inherited JavaScript installers before using the reviewed archive.
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/pnpm /usr/local/bin/pnpx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn*
ADD --checksum=sha256:80db3c56a93e915268e9e0f44cf98df41be811a0014bc01bbb9c1a732fc211cf https://registry.npmjs.org/pnpm/-/pnpm-11.29.1.tgz /tmp/pnpm.tgz
RUN mkdir /opt/pnpm && tar -xzf /tmp/pnpm.tgz --strip-components=1 -C /opt/pnpm && rm /tmp/pnpm.tgz
ENV HOME=/tmp \
    XDG_CACHE_HOME=/tmp/cache \
    XDG_DATA_HOME=/tmp/data
WORKDIR /app
RUN chown 10001:10001 /app
COPY --chown=10001:10001 package.json pnpm-lock.yaml pnpm-workspace.yaml ./
USER 10001:10001
RUN node /opt/pnpm/bin/pnpm.mjs install --frozen-lockfile --ignore-scripts --ignore-pnpmfile --pm-on-fail=ignore --config.runtime=false --config.runtime-on-fail=error --config.update-notifier=false

FROM os-patched AS runtime
# This stage can be scheduled independently of the dependency stage.
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"
# The running dev server does not need package managers.
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/pnpm /usr/local/bin/pnpx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn*
ENV HOME=/tmp
WORKDIR /app
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json package-lock.json tsconfig.json index.html vite.config.ts ./
COPY src/ ./src/
USER 10001:10001
EXPOSE 5173
ENTRYPOINT ["node"]
CMD ["node_modules/vite/bin/vite.js", "--host", "0.0.0.0", "--configLoader", "native"]
