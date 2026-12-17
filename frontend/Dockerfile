# These reviewed candidates still have OS/npm blockers. Preflight MUST pass before build.
FROM node:24.24.0-bookworm-slim@sha256:987aaf3d2df4ec9686fff519d7a4f88b30843b1eed8576c14a045db49fcced96 AS dependencies
# Accident guard only: approval must come from a completed evidence review.
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"

ENV HOME=/tmp \
    NPM_CONFIG_CACHE=/tmp/npm-cache
WORKDIR /app
RUN chown 10001:10001 /app
COPY --chown=10001:10001 package.json package-lock.json ./
USER 10001:10001
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM node:24.24.0-bookworm-slim@sha256:987aaf3d2df4ec9686fff519d7a4f88b30843b1eed8576c14a045db49fcced96 AS runtime
# This stage can be scheduled independently of the dependency stage.
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"
# The running dev server does not need package managers.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg
ENV HOME=/tmp
WORKDIR /app
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json package-lock.json tsconfig.json index.html vite.config.ts ./
COPY src/ ./src/
USER 10001:10001
EXPOSE 5173
ENTRYPOINT ["node"]
CMD ["node_modules/vite/bin/vite.js", "--host", "0.0.0.0", "--configLoader", "native"]
