# Coppervale and Pinewick: two fictional apps that use Flagsmith the way any
# customer's app does. flagtrail watches their Flagsmith; the apps don't know it.
#   docker compose -f compose.yaml -f compose.showcase.yaml up -d --build --wait
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
RUN useradd --uid 10002 --user-group --no-create-home --home-dir /data --shell /usr/sbin/nologin showcase \
    && install -d -m 755 -o showcase -g showcase /data /config
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.txt
COPY showcase /app/showcase
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
USER showcase
WORKDIR /data
EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=2)"]
CMD ["uvicorn", "showcase.app:app", "--host", "0.0.0.0", "--port", "8090"]
