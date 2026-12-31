# Access audit

Access shows who has permissions on which infrastructure resources, flags excessive grants by severity, lets users switch between `Users and accounts` and `Resources`, search by name or email, and jump between Access and the Map.

## Sub-features

- `access-identity-list` lists identities and groups ranked by excessive-access severity.
- `access-identity-detail` opens an identity's detail panel (`Looks excessive`, `Groups and roles`, `Permissions`).
- `access-search` filters users/accounts or resources by name, email, or kind and shows an empty state on no matches.
- `access-resource-view` switches to `Resources` and opens who can reach a resource (`payroll-files` or `orders-db`).
- `access-from-map` reaches a resource's access view directly from the Map inspector's `See who has access` link.

## How to get to it (user POV)

- Choose the `Access` link in the top navigation bar (`#access`).
- From the Map inspector on any entity, choose `See who has access` (`#access/resource/<encoded-entity-id>`).

## Driving it with control-pv.mjs

Preconditions:

- Instance is launched with `--seed` (`examples/company.yaml` includes `Anna Berg`, `Robin Vance`, `Anyone on the internet`, `Production account`, `payroll-files`, and `orders-db`) and `control-pv.mjs doctor --run-id "$RUN_ID"` reports `healthy: true`.

- **Open Access page.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Access"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role heading --name "Access"`. The `Users and accounts` link is `current=page` and the status summary reports seeded identities and risk counts.
- **Search and open an identity.** Search for `anna` and open `Anna Berg`. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role searchbox --name "Search users and accounts by name, e-mail or kind" --value "anna"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Anna Berg"`, and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role complementary --name "What this can reach: Anna Berg"`. The detail panel shows `Platform admins` and `Looks excessive` (Owner on `Production account`).
- **Verify empty search state.** Clear and search for a non-existent string. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role searchbox --name "Search users and accounts by name, e-mail or kind" --value "zz-no-match"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --text "Nothing matches"`. Restore empty query afterwards.
- **Switch to Resources view.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Resources"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role searchbox --name "Search resources by name or kind"`, and `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "payroll-files"`. The panel `Who can reach this: payroll-files` opens and highlights `Anyone on the internet`.
- **Capture proof.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" snapshot --aria --path "$EVIDENCE/access-resource.aria.txt"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/access-resource.png"`.

## Gotchas

- Without a connector that reports IAM data (`--seed` or AWS/Azure/GCP/Kubernetes/Push access), Access renders the `No connector reports who has access yet` empty state; that is not a failure unless `--seed` was requested.
- Searching in `Users and accounts` keeps its query separately from `Resources`; clear the query before asserting full list counts.
- `Viewer` roles in `--enterprise` mode still see Access only if authorized; verify role-specific permissions with `--enterprise --groups pv-viewers` when testing RBAC.
