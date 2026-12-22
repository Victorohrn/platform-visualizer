# What the access audit rates and what it misses

## What counts as excessive

| Rating | Finding |
| --- | --- |
| High | Decides who has access in a whole account, subscription, project or cluster |
| High | Anyone can change it, or an outsider decides who has access |
| Medium | Can change everything, or read every secret, in a whole account or service |
| Medium | Anyone can read it, or an outsider can make changes |
| Low | Can change some things across a whole account or service |
| Low | Decides who has access to one resource, group of resources or namespace |
| Low | Has the same role already, from a group or a wider grant |

Access through groups, nested groups and roles counts for the person who gets it. A finding is a question to ask, not proof of a mistake: some people have to be administrators.

Identities that different connectors report with the same e-mail address are shown as one.

## What it does not see

The audit shows what was given. It does not know what is used. Conditions, deny rules and permission boundaries are shown as a limit on the permission, where a connector reads them. They do not lower the rating.

| Connector | Not included |
| --- | --- |
| AWS | IAM Identity Center assignments, organisation policies, the root user, and policies on buckets, keys and other resources. `iam:PassRole` together with the right to start something can lead to more than is shown. |
| Azure | Roles that are eligible but not active in Privileged Identity Management, deny assignments, access policies of key vaults, Azure Lighthouse, and people who can add themselves to a group. |
| Google Cloud | Access given on folders or the organisation, members of Google groups, and deny policies. Outsiders are not marked. Changes can take up to 36 hours to show. |
| Kubernetes | Access that EKS, AKS or GKE give outside of RBAC, and service accounts without a binding. The right to approve certificate requests can lead to more than is shown. |

The **Access** page names the connectors it covers, the ones it leaves out, and everything they could not read.
