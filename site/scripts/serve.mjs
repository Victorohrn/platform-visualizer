// Serves a built site the way the Caddyfile does: the same headers, a real 404, and compressed text.
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { createGzip } from 'node:zlib';
import { SITE } from './lib.mjs';

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.xml': 'application/xml',
  '.txt': 'text/plain; charset=utf-8',
};

export function headersOfCaddyfile() {
  const block = /\n\(security\) \{\n\theader \{\n([\s\S]*?)\n\t\}/.exec(
    readFileSync(join(SITE, 'Caddyfile'), 'utf8'),
  )?.[1];
  const headers = Object.fromEntries(
    Array.from(block?.matchAll(/^\t\t([A-Z][\w-]+) "(.*)"$/gm) ?? [], ([, name, value]) => [name, value]),
  );
  if (!headers['Content-Security-Policy']) throw new Error('Found no Content-Security-Policy in the Caddyfile.');
  return headers;
}

export async function serve(directory, port = 0) {
  const headers = headersOfCaddyfile();
  const server = createServer((request, response) => {
    const path = normalize(decodeURIComponent(new URL(request.url, 'http://localhost').pathname));
    if (path === '/healthz') return response.writeHead(200, headers).end('ok');
    let file = join(directory, path);
    if (existsSync(file) && statSync(file).isDirectory()) {
      if (!path.endsWith('/')) return response.writeHead(308, { Location: `${path}/` }).end();
      file = join(file, 'index.html');
    }
    const found = existsSync(file);
    if (!found) file = join(directory, '404.html');
    const type = TYPES[extname(file)] ?? 'application/octet-stream';
    const packed = !/image\/(webp|png)|font/.test(type);
    response.writeHead(found ? 200 : 404, {
      ...headers,
      'Content-Type': type,
      'Cache-Control': found && path.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache',
      ...(packed ? { 'Content-Encoding': 'gzip' } : {}),
    });
    const body = createReadStream(file);
    (packed ? body.pipe(createGzip()) : body).pipe(response);
  });
  await new Promise((done) => server.listen(port, '127.0.0.1', done));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    close: () =>
      new Promise((done) => {
        server.closeAllConnections();
        server.close(done);
      }),
  };
}
