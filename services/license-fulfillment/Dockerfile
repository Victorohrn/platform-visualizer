# Build from the repository root:
#   docker build -f services/license-fulfillment/Dockerfile .
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS build
WORKDIR /app

ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

COPY services/license-fulfillment/package.json services/license-fulfillment/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile --prod

FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS runtime

RUN apt-get update \
  && apt-get upgrade -y --no-install-recommends \
  && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
  && install -d -o node -g node -m 0700 /data

# Dependencies sit above both source trees, so the shared product code finds zod there too.
COPY --from=build --chown=root:root /app/node_modules /app/node_modules
COPY --from=build --chown=root:root /app/package.json /app/package.json
COPY --chown=root:root src/shared /app/src/shared
COPY --chown=root:root src/server/license.ts /app/src/server/license.ts
COPY --chown=root:root src/server/connectors/contract.ts /app/src/server/connectors/contract.ts
COPY --chown=root:root src/server/monitoring/redact.ts /app/src/server/monitoring/redact.ts
COPY --chown=root:root services/license-fulfillment/package.json /app/services/license-fulfillment/package.json
COPY --chown=root:root services/license-fulfillment/src /app/services/license-fulfillment/src

WORKDIR /app/services/license-fulfillment

ENV NODE_ENV=production \
  HOST=0.0.0.0 \
  PORT=8080 \
  DATA_DIR=/data

USER node
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "src/healthcheck.ts"]

CMD ["node", "src/main.ts"]
