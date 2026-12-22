# Inventory files and the push API

Both use the same format. An inventory file is YAML or JSON that Platform Visualizer reads. With the push API, your script sends the JSON itself.

```yaml
entities:
  - id: payroll              # unique in this list
    kind: app
    name: Payroll            # shown on the map, defaults to the id
    group: Finance
    status: up               # up, down or unknown
    addresses: [payroll.corp.example]
    listens: [443]
    attributes: { Owner: HR systems }
    runs_on: web-01
    depends_on:
      - payroll-db
      - { address: api.bank.example, port: 443 }
```

## Relations

`runs_on`, `attached_to`, `part_of`, `routes_to`, `depends_on` and `connects_to`. Each takes one target or a list. A target is one of:

- the `id` of another entity in the list
- the name of something another connector found, such as `web-01`
- `{ address, port }`, which finds whatever answers there

A target nobody knows is drawn as an external host.

Several targets under `runs_on`, `routes_to` or `attached_to` count as each other's backup: losing one is a risk, losing all is an outage. Everything under `depends_on` is required.

## Kinds

- **Applications:** `app`, `service`, `workload`, `container`, `process`, `function`, `database`, `storage`, `load_balancer`, `ingress`, `dns_record`, `tunnel`, `resource`
- **Servers:** `server`, `vm`, `hypervisor`, `cluster`, `device`
- **Networks:** `network`, `subnet`, `vpc`, `vpn`, `router`, `switch`, `access_point`, `firewall`
- **Outside:** `external`, `internet`

## Matching other connectors

To describe something another connector also reports, give it the same key, for example `keys: ["mac:52:54:00:aa:bb:cc"]` or `keys: ["machine-id:…"]`. The two become one entity.

## Sending with the push API

Add the Push API connector, then send the complete list each time. It replaces the previous one.

```sh
curl -X PUT http://127.0.0.1:4680/api/push/<id> \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"entities": [{"id": "crm", "kind": "app", "runs_on": "web-01"}]}'
```
