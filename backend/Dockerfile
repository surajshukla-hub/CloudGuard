FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY pyproject.toml ./
COPY app ./app
RUN pip install . && useradd --system --uid 10001 --home /nonexistent cloudguard
COPY alembic.ini ./
COPY alembic ./alembic

USER cloudguard
EXPOSE 8000
# Migrations run in the entrypoint of the api service (see docker-compose.yml).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
