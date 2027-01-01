FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS build
WORKDIR /app

ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src
COPY ee ./ee
COPY examples ./examples
ARG INCLUDE_EE=true
RUN if [ "$INCLUDE_EE" != "true" ]; then rm -rf ./ee && mkdir -p ./ee; fi
RUN pnpm build && pnpm prune --prod

FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS runtime
WORKDIR /app

ARG INSTALL_SSH_CLIENT=true

RUN apt-get update \
  && apt-get upgrade -y --no-install-recommends \
  && apt-get install -y --no-install-recommends ca-certificates $(if [ "$INSTALL_SSH_CLIENT" = "true" ]; then echo openssh-client; fi) \
  && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
  && install -d -o node -g node -m 0700 /data

# Application code and dependencies remain owned by root:root (read-only to UID 1000).
COPY --from=build --chown=root:root /app/node_modules ./node_modules
COPY --from=build --chown=root:root /app/package.json ./package.json
COPY --from=build --chown=root:root /app/src/server ./src/server
COPY --from=build --chown=root:root /app/src/shared ./src/shared
COPY --from=build --chown=root:root /app/ee ./ee
COPY --from=build --chown=root:root /app/examples ./examples
COPY --from=build --chown=root:root /app/dist ./dist

ENV NODE_ENV=production \
  HOST=0.0.0.0 \
  PORT=4680 \
  DATA_DIR=/data

USER node
EXPOSE 4680
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "src/server/healthcheck.ts"]

CMD ["node", "src/server/main.ts"]
