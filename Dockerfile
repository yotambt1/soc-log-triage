FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --no-create-home app
WORKDIR /app
COPY --from=builder /install /usr/local
COPY triage ./triage
USER 10001
EXPOSE 8090
# default: API server. CLI: docker run --rm -v $PWD:/logs IMAGE python -m triage --auth /logs/auth.log
CMD ["uvicorn", "triage.api:app", "--host", "0.0.0.0", "--port", "8090"]
