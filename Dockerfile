# Second Desk Citadel, combined security suite (stdio)
# The server is Python standard library only, so there is nothing to
# install: no pip step, no requirements file.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY . .

# No secrets are baked into this image and the server needs none
# of its own: every tool works on a path or a URL the caller
# passes in, and no tool ever prints a secret value.

# stdio is the server's only transport.
CMD ["python3", "mcp_server.py"]
