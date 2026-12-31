import { readdir, stat } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isEnterpriseMode } from '../crypto.ts';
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

function isInsideDirectory(parent: string, child: string): boolean {
  const rel = relative(resolve(parent), resolve(child));
  return rel === '' || (!rel.startsWith('..') && !rel.startsWith('/'));
}

export async function loadConnectors(
  dataDirectory: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<Map<string, ConnectorDefinition>> {
  const connectors = new Map(BUILT_IN.map((c) => [c.type, c]));
  if (env.ENABLE_CUSTOM_CONNECTORS?.trim().toLowerCase() !== 'true') {
    return connectors;
  }
  const customDir = env.CUSTOM_CONNECTORS_DIR?.trim();
  if (!customDir) {
    throw new Error(
      'ENABLE_CUSTOM_CONNECTORS=true requires CUSTOM_CONNECTORS_DIR pointing to a dedicated read-only directory outside DATA_DIR.',
    );
  }
  const resolvedCustomDir = resolve(customDir);
  if (isInsideDirectory(dataDirectory, resolvedCustomDir)) {
    throw new Error(
      'CUSTOM_CONNECTORS_DIR must not live inside writable DATA_DIR (prevents persistent code execution from mutable storage).',
    );
  }
  const dirStat = await stat(resolvedCustomDir);
  if (!dirStat.isDirectory()) {
    throw new Error(`CUSTOM_CONNECTORS_DIR "${resolvedCustomDir}" is not a directory.`);
  }
  if ((dirStat.mode & 0o022) !== 0) {
    throw new Error(
      `CUSTOM_CONNECTORS_DIR "${resolvedCustomDir}" must not be group- or world-writable (mode ${(dirStat.mode & 0o777).toString(8)}).`,
    );
  }
  if (isEnterpriseMode(env) && env.ALLOW_UNSIGNED_CUSTOM_CONNECTORS?.trim().toLowerCase() !== 'true') {
    throw new Error(
      'Custom connector dynamic loading is disabled in PV_ENTERPRISE_MODE=true unless ALLOW_UNSIGNED_CUSTOM_CONNECTORS=true is explicitly set for an operator-managed read-only plugin image.',
    );
  }
  const files = await readdir(resolvedCustomDir).catch(() => [] as string[]);
  for (const file of files.filter((f) => /\.(ts|js|mjs)$/.test(f)).sort()) {
    const filePath = join(resolvedCustomDir, file);
    const fileStat = await stat(filePath);
    if (!fileStat.isFile() || (fileStat.mode & 0o022) !== 0) {
      throw new Error(`Custom connector "${filePath}" must be a non-group/world-writable regular file.`);
    }
    const { default: connector } = (await import(pathToFileURL(filePath).href)) as { default?: ConnectorDefinition };
    if (!connector?.type || !connector.name || !Array.isArray(connector.fields)) {
      throw new Error(`${filePath} does not default-export a connector`);
    }
    connectors.set(connector.type, connector);
  }
  return connectors;
}
