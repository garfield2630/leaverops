FROM python:3.12-slim
WORKDIR /app
COPY src ./src
COPY README.md LICENSE ./
ENV PYTHONPATH=/app/src LEAVEROPS_DB=/data/leaverops.db LEAVEROPS_HOST=0.0.0.0 LEAVEROPS_PORT=8080
RUN useradd --system --home /app leaverops && mkdir -p /data && chown leaverops /data
USER leaverops
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["python3", "-m", "leaverops", "serve"]
