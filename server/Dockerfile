# Activation backend image. Python stdlib only: no pip, no lockfile, nothing to
# audit but the interpreter.
FROM python:3.12-slim

# Not root: the process reads one secret and writes one JSON file.
RUN useradd --create-home --uid 10001 activate
WORKDIR /app

COPY activate_server.py /app/activate_server.py

# The secret is mounted at run time, never baked in: an image with the key inside
# gives the key to everyone who can pull it.
ENV ACTIVATION_SECRET=/run/secrets/secret.key \
    ACTIVATION_HOST=0.0.0.0 \
    ACTIVATION_PORT=8080 \
    ACTIVATION_STORE=/data/store.json \
    ACTIVATION_ADMIN_HOST=127.0.0.1 \
    ACTIVATION_ADMIN_PORT=8081 \
    ACTIVATION_REVOKE_FILE=/data/revoke.txt

RUN mkdir -p /data && chown activate /data
USER activate

EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD python3 -c "import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2).status == 200 else 1)"

CMD ["python3", "/app/activate_server.py"]
