# The SentinelLite server. The agent runs directly on the computer it monitors.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements-server.txt .
RUN pip install --no-cache-dir -r requirements-server.txt

COPY agent/ agent/
COPY common/ common/
COPY server/ server/
COPY rules/ rules/
COPY dashboard/ dashboard/

# The agent code is not run here. The server uses it to recognise unchanged agents.

# Run without root rights. Only the data folder is writable.
RUN useradd --system --uid 10001 sentinel && install -d -o sentinel /data
USER sentinel
VOLUME /data

EXPOSE 8000
CMD ["python", "-m", "server.main", "--host", "0.0.0.0", "--port", "8000"]
