import * as http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import type { AddressInfo } from 'node:net';
import { mock } from 'node:test';
import type { Topology } from '../src/shared/model.ts';
import type { Config, ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';
import { resolveTopology } from '../src/server/resolve.ts';

type Handler = (request: { host: string; method: string; url: string; headers: http.IncomingHttpHeaders; body: string }) => unknown;

let handler: Handler = () => undefined;

/** Sends every https request of the connectors to `handle`. `undefined` becomes a 404. */
export async function serveHttps() {
  const server = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      const answer = handler({ host: String(request.headers['x-original-host']), method: request.method!, url: request.url!, headers: request.headers, body });
      const cookie = request.url!.includes('login') ? { 'set-cookie': 'TOKEN=abc; Path=/; HttpOnly' } : {};
      response.writeHead(answer === undefined ? 404 : 200, { 'content-type': 'application/json', ...cookie });
      response.end(JSON.stringify(answer ?? { message: 'not found' }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  mock.method(https, 'request', (target: URL, options: http.RequestOptions, callback: (r: http.IncomingMessage) => void) =>
    http.request(`http://127.0.0.1:${port}${target.pathname}${target.search}`, { ...options, headers: { ...(options.headers as http.OutgoingHttpHeaders), 'x-original-host': target.host } }, callback),
  );
  syncBuiltinESMExports();
  server.unref();
}

export async function collect(connector: ConnectorDefinition, config: Config, handle: Handler) {
  handler = handle;
  const warnings: string[] = [];
  const snapshot = await connector.collect!({ config, signal: new AbortController().signal, warn: (w) => warnings.push(w) });
  return { snapshot, warnings, topology: resolveTopology([{ connectorId: 'c', snapshot }]) };
}

export const resolveAll = (...snapshots: Snapshot[]) => resolveTopology(snapshots.map((snapshot, i) => ({ connectorId: `c${i}`, snapshot })));

/** Links as "from relation to" using names, which is what the assertions are about. */
export function sentences({ entities, links }: Topology): string[] {
  const names = new Map(entities.map((e) => [e.id, e.name]));
  return links.map((l) => `${names.get(l.from)} ${l.relation} ${names.get(l.to)}`).sort();
}

export const entity = ({ entities }: Topology, name: string) => {
  const found = entities.filter((e) => e.name === name);
  if (found.length !== 1) throw new Error(`Expected one "${name}", found ${found.length} among: ${entities.map((e) => e.name).join(', ')}`);
  return found[0]!;
};
