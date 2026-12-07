FROM node:22-bookworm-slim AS lighthouse-cli

ARG LIGHTHOUSE_VERSION=13.7.0
RUN npm install --global --ignore-scripts "lighthouse@${LIGHTHOUSE_VERSION}" \
    && node --version \
    && lighthouse --version

FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/webguard \
    CHROME_PATH=/usr/bin/google-chrome

WORKDIR /app

# Install Chrome's signed Debian package; apt installs its required Linux libraries.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg fonts-liberation; \
    install -d -m 0755 /etc/apt/keyrings; \
    curl -fsSL https://dl.google.com/linux/linux_signing_key.pub \
        | gpg --dearmor -o /etc/apt/keyrings/google-chrome.gpg; \
    chmod 0644 /etc/apt/keyrings/google-chrome.gpg; \
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main\n' \
        "$(dpkg --print-architecture)" > /etc/apt/sources.list.d/google-chrome.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends google-chrome-stable; \
    rm -rf /var/lib/apt/lists/*

# Copy Node and the complete globally installed Lighthouse dependency tree.
COPY --from=lighthouse-cli /usr/local/bin/node /usr/local/bin/node
COPY --from=lighthouse-cli /usr/local/lib/node_modules /usr/local/lib/node_modules

# Avoid npm's stage-specific launcher path; invoke Lighthouse from its installed package.
RUN printf '%s\n' \
    '#!/bin/sh' \
    'exec /usr/local/bin/node /usr/local/lib/node_modules/lighthouse/cli/index.js "$@"' \
    > /usr/local/bin/lighthouse \
    && chmod 0755 /usr/local/bin/lighthouse

RUN python --version \
    && node --version \
    && lighthouse --version \
    && lighthouse --help >/dev/null \
    && google-chrome --version

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY . /app

# These are build-only placeholders; no deployment credentials are baked into the image.
RUN SECRET_KEY=collectstatic-build-placeholder-not-a-secret \
    DEBUG=False \
    ALLOWED_HOSTS=localhost \
    DATABASE_URL=postgresql://build:build@localhost:5432/build \
    python manage.py collectstatic --noinput

RUN groupadd --system --gid 10001 webguard \
    && useradd --system --uid 10001 --gid webguard --home-dir /home/webguard --create-home webguard \
    && chown -R webguard:webguard /home/webguard

USER webguard

EXPOSE 8000

CMD ["sh", "-c", "exec gunicorn config.wsgi:application --bind 0.0.0.0:${PORT:-8000} --workers ${WEB_CONCURRENCY:-2} --timeout ${GUNICORN_TIMEOUT:-240}"]
