# Reviewed source remediation only. No build or application execution is authorized.
FROM node:24.24.0-alpine3.25@sha256:315dfd2667ee8871f17e3ff68ceb3712a85c42f50356853103d1d341e7b5fb70 AS os-patched
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"
# Exact signed Alpine packages; no glibc or compatibility package is introduced.
ADD --checksum=sha256:c052b732278c0ddae64ae49c1e1c0c0243a2657402a3dbd2028d6e75f24b1c8b https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/busybox-1.38.0-r13.apk /tmp/os-patches/busybox-1.38.0-r13.apk
ADD --checksum=sha256:dff14c9e59422138bc9317b8a6eedaf23aae8ed05b82b02a7d3a1dbf12cad7a4 https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/busybox-binsh-1.38.0-r13.apk /tmp/os-patches/busybox-binsh-1.38.0-r13.apk
ADD --checksum=sha256:5933ae84f4ad0d1e60752ff39a8016e4a649f0e6817f3cb712f82234a7e97b0f https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/ssl_client-1.38.0-r13.apk /tmp/os-patches/ssl_client-1.38.0-r13.apk
RUN --network=none apk add --no-network --no-cache --repositories-file /dev/null /tmp/os-patches/busybox-1.38.0-r13.apk /tmp/os-patches/busybox-binsh-1.38.0-r13.apk /tmp/os-patches/ssl_client-1.38.0-r13.apk && \
    apk info --installed 'busybox=1.38.0-r13' && \
    apk info --installed 'busybox-binsh=1.38.0-r13' && \
    apk info --installed 'ssl_client=1.38.0-r13' && \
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
