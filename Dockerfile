FROM python:3.12-slim

WORKDIR /app

COPY requirements-relay.txt pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir -r requirements-relay.txt \
    && pip install --no-cache-dir --no-deps .

ENV PORT=8080
EXPOSE 8080

CMD ["sh", "-c", "uvicorn strain.relay:render_app --host 0.0.0.0 --port ${PORT:-8080}"]
