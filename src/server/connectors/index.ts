import { readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { aws } from './aws.ts';
import { azure } from './azure.ts';
import { cloudflare } from './cloudflare.ts';
import type { ConnectorDefinition } from './contract.ts';
import { docker } from './docker.ts';
import { gcp } from './gcp.ts';
import { inventory, push } from './inventory.ts';
import { kubernetes } from './kubernetes.ts';
import { linux } from './linux.ts';
import { proxmox } from './proxmox.ts';
import { tailscale } from './tailscale.ts';
import { terraform } from './terraform.ts';
import { unifi } from './unifi.ts';
import { vsphere } from './vsphere.ts';

const BUILT_IN = [linux, docker, kubernetes, proxmox, vsphere, tailscale, unifi, cloudflare, aws, azure, gcp, terraform, inventory, push];

/** Built-in connectors plus every module in `<data>/connectors` that default-exports one. */
export async function loadConnectors(dataDirectory: string): Promise<Map<string, ConnectorDefinition>> {
  const connectors = new Map(BUILT_IN.map((c) => [c.type, c]));
  const directory = join(resolve(dataDirectory), 'connectors');
  const files = await readdir(directory).catch(() => [] as string[]);
  for (const file of files.filter((f) => /\.(ts|js|mjs)$/.test(f)).sort()) {
    const { default: connector } = (await import(pathToFileURL(join(directory, file)).href)) as { default?: ConnectorDefinition };
    if (!connector?.type || !connector.name || !Array.isArray(connector.fields)) throw new Error(`${join(directory, file)} does not default-export a connector`);
    connectors.set(connector.type, connector);
  }
  return connectors;
}
