FROM ghcr.io/astral-sh/uv:0.9.14 AS uv
FROM python:3.13-slim

COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked
COPY . .

EXPOSE 8080
CMD ["uv", "run", "--no-sync", "flask", "--app", "main", "run", "--debug", "--host", "0.0.0.0", "--port", "8080"]
