# Build from the repository root: docker build -f site/Dockerfile .
# The site uses the analysis code of the product, so its context is the whole repository. Dockerfile.dockerignore lists what it gets.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS build
WORKDIR /repository/site

ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

COPY site/package.json site/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY assets/icon.svg /repository/assets/
COPY public/theme-init.js /repository/public/
COPY src /repository/src
COPY site ./

# Baked into the pages. Empty means unset. site/.env.example describes them.
ARG VITE_SITE_URL
ARG VITE_DEMO_URL
ARG VITE_CHECKOUT_TEAM_MONTHLY_URL
ARG VITE_CHECKOUT_TEAM_ANNUAL_URL
ARG VITE_ENTERPRISE_CONTACT_URL
ARG VITE_SUPPORT_URL
RUN pnpm build

# caddy:2-alpine, v2.11.9
FROM caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS runtime

# The binary may bind low ports. Without any capabilities and with no-new-privileges, the kernel would refuse to start it.
RUN setcap -r /usr/bin/caddy

COPY site/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /repository/site/dist /srv
RUN caddy validate --config /etc/caddy/Caddyfile

USER 1000:1000
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
