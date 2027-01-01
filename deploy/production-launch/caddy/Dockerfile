# Stock Caddy has no rate limiter, and a public demo needs one.
FROM caddy:2.11.9-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS build
RUN xcaddy build v2.11.9 \
  --with github.com/mholt/caddy-ratelimit@5625512f24f6f59d6f64fb3aafe5eecff0b286db

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
COPY --from=build /usr/bin/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile
# A binary with a file capability cannot start under cap_drop ALL and no-new-privileges. Docker lets
# any user bind ports 80 and 443 inside the container, so the capability is not needed.
RUN setcap -r /usr/bin/caddy \
  && install -d -o 1000 -g 1000 -m 0700 /data/caddy /config/caddy \
  && chown 1000:1000 /data /config
USER 1000:1000
