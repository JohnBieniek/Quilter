# These reviewed candidates still have OS blockers. Preflight MUST pass before build.
FROM ghcr.io/astral-sh/uv:0.13.17@sha256:8a8ced7a249d54afdfd379333702f195b60da67fed5c8889770fb02202ac6919 AS uv
FROM python:3.13.18-slim-trixie@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d AS dependencies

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

FROM python:3.13.18-slim-trixie@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d AS runtime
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
