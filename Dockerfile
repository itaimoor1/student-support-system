# Optional container image for the Student Support Case Management System.
# Build:  docker build -t student-support .
# Run:    see docs/DEPLOYMENT.md (keys, HTTPS and backups are required for real use)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install only the run-time libraries (pytest stays out of the image) and the
# waitress production WSGI server.
COPY requirements.txt .
RUN grep -v -i '^pytest' requirements.txt > /tmp/runtime.txt \
    && pip install --no-cache-dir -r /tmp/runtime.txt "waitress==3.0.2" \
    && rm /tmp/runtime.txt

COPY app.py seed.py ./
COPY support ./support

# Run as an unprivileged user. instance/ (databases, uploads, local keys) is
# the only writable folder and should be mounted as a volume.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/instance \
    && chown appuser:appuser /app/instance
USER appuser
VOLUME ["/app/instance"]

EXPOSE 8000
CMD ["waitress-serve", "--listen=0.0.0.0:8000", "app:app"]
