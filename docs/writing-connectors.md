# Writing a connector

Dynamic custom connector loading is disabled by default so writable data volumes cannot execute arbitrary code. To load custom `.ts`, `.js`, or `.mjs` connector modules, place them in a dedicated root-owned, read-only directory **outside** `DATA_DIR` (never group- or world-writable) and start the server with:

```sh
ENABLE_CUSTOM_CONNECTORS=true CUSTOM_CONNECTORS_DIR=/app/custom-connectors
```

In `PV_ENTERPRISE_MODE=true`, dynamic loading also requires `ALLOW_UNSIGNED_CUSTOM_CONNECTORS=true` for an operator-managed read-only plugin image. Only add code you trust, because custom connectors run with the same rights as the server.

```ts
export default {
  type: 'netbox',
  name: 'NetBox',
  category: 'Networks', // or 'Servers and containers', 'Clouds', 'Everything else'
  summary: 'Devices from NetBox.',
  access: 'A read-only API token.',
  fields: [
    { key: 'url', label: 'Address', type: 'text', required: true },
    { key: 'token', label: 'API token', type: 'secret', required: true },
  ],
  async collect({ config, signal, warn }) {
    const response = await fetch(`${config.url}/api/dcim/devices/?limit=0`, {
      headers: { authorization: `Token ${config.token}` },
      signal,
    });
    if (!response.ok) throw new Error(`NetBox answered ${response.status}`);
    const { results } = await response.json();
    return {
      entities: results.map((device) => ({
        id: String(device.id),
        kind: 'server',
        name: device.name,
        addresses: device.primary_ip ? [device.primary_ip.address.split('/')[0]] : [],
      })),
      links: [],
    };
  },
};
```

- Throw when nothing useful can be read. The message is shown to the user, so keep secrets out of it. The last good result stays on the map with an unknown status.
- Call `warn` when only a part could not be read.
- `fields` of type `secret` are never sent back to the browser.
- A link is `{ from, to, relation, evidence, redundant, detail }` and always means that `from` needs `to`. Its ends are entity ids, or `{ address, port }` when you know where something connects but not what it is.
- Set `redundant` on links to targets that can stand in for each other. When an entity has several such sets, use a different string for each, such as `redundant: 'cache'`.
- Set `placeholder` on something you only saw from the outside, such as a neighbour. It gives way to whatever another connector knows about the same address or port.
- Give entities `keys` that identify them everywhere, such as `mac:…`, so they merge with what other connectors report.

- Return `access` with `identities`, `scopes` and `grants` to take part in the access audit. The fields are those of [an inventory file](inventory.md#who-has-access). When access cannot be read, call `warn` and leave `access` out. An empty list says that nobody has access.

The full contract is in [`src/server/connectors/contract.ts`](../src/server/connectors/contract.ts).
