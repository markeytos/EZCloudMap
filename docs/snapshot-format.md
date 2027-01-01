# Snapshot format

A snapshot is one JSON file. The dashboard and every command read it, and nothing else is needed.

```json
{
  "schema": "ezcloudmap/1.0",
  "scannedAt": "2026-12-31T14:00:00+00:00",
  "tenantID": "20000000-0000-0000-0000-000000000000",
  "tenantName": "Fabrikam",
  "isRedacted": false,
  "coverage": [],
  "nodes": [],
  "edges": []
}
```

Any file whose schema starts with `ezcloudmap/1.` can be read. Skip properties, types and settings that you don't know, because later 1.x versions can add some.

Run `ezcloudmap sample` to get two complete examples.

## Coverage

One entry per area, such as "Azure roles" or "Conditional Access":

```json
{ "area": "Azure resources", "state": "complete", "detail": "", "unreadItems": [] }
```

The state is `complete`, `partial`, `denied` or `failed`. Check it before you conclude that something does not exist.

`unreadItems` holds the IDs of single things that could not be read while the rest of a `partial` area was. If an area is `partial` and this list is empty, don't rely on any of it being complete.

Areas: Azure resources, Azure roles, Eligible Azure roles, Policies and locks, Logging settings, Entra log settings, Defender plans, Sentinel rules, Log arrival, Entra apps and certificates, Entra users and groups, Entra roles, Eligible Entra roles, Conditional Access.

## Nodes

A node is a thing: a resource, a person, an app, a certificate, a rule.

```json
{
  "id": "/subscriptions/10000000-0000-0000-0000-000000000001/resourcegroups/rg-payments/providers/microsoft.keyvault/vaults/kv-payments",
  "type": "resource",
  "name": "kv-payments",
  "parentID": "/subscriptions/10000000-0000-0000-0000-000000000001/resourcegroups/rg-payments",
  "settings": { "publicNetworkAccess": "Enabled", "resourceType": "microsoft.keyvault/vaults" },
  "lists": {}
}
```

- `id` is the Azure resource ID in lower case, or a name with a prefix, such as `entra:<object ID>`.
- `parentID` is what contains it. Role assignments apply to everything below, so follow it upwards to find inherited access.
- `settings` holds single values as text. `lists` holds several values for one name, such as IP ranges. Only settings that EZCloudMap knows are kept. Tags are not.

Types: `rootScope`, `managementGroup`, `subscription`, `resourceGroup`, `resource`, `user`, `group`, `app`, `managedIdentity`, `unknownPrincipal`, `roleDefinition`, `directoryRole`, `graphPermission`, `credential`, `policyAssignment`, `policyExemption`, `lock`, `diagnosticSetting`, `defenderPlan`, `sentinelRule`, `sentinelAutomation`, `logTable`, `conditionalAccess`.

Some settings and lists need an explanation:

| Name | On | Meaning |
|---|---|---|
| `state` | Groups, apps and deleted identities | `found`, `deleted`, or `foreign` for a group that belongs to a partner's tenant |
| `state` | Conditional Access | Whether the policy is on, off or only reporting, in Entra's own words |
| `roleAssignable` | Groups | `true` if only privileged administrators can change the members |
| `hiddenMembers` | Groups | `true` if the group hides its members from people outside it |
| `directoryScope` | Entra roles | The app or administrative unit the role is limited to. Such a role is a node of its own, and its ID ends in `/limited/<scope>`. |
| `scopedApp`, `scopedGroup` | Entra roles | The ID of the app or group the role is limited to, if it is limited to one |
| `condition` | Role definitions and `role` edges | The condition that limits the role, as Azure stores it |
| `entraSignIn` | Kubernetes | Whether people sign in to the cluster with Entra |
| `templateDeployment` | Key Vault | Whether a deployment may read secrets from the vault |
| `policyRules` | Conditional Access | One line per condition or control, such as `users.excludeUsers=<object ID>` |
| `inboundRules` | Network security groups | One line per rule |
| `networkDefaultAction` | Services with a firewall | `Deny` if only the addresses in `allowedIPRanges` and chosen networks get in. Missing if the rules could not be read |
| `networkInterfaces` | Virtual machines | IDs of the machine's network interfaces |
| `privateIPs`, `publicIPs`, `applicationSecurityGroups`, `loadBalancers` | Network interfaces | Its private addresses, and the IDs of its public addresses, its groups, and the load balancers in front of it |

Not everything in the tenant is included. Groups are listed when they hold access. Apps that belong to another tenant, such as Microsoft's own, are listed when they were given something here.

## Edges

An edge is a link between two nodes:

```json
{
  "from": "entra:archive-job",
  "to": "/subscriptions/10000000-0000-0000-0000-000000000002/resourcegroups/rg-web",
  "kind": "role",
  "label": "Contributor",
  "state": "active",
  "settings": { "roleDefinitionID": "role:contributor" }
}
```

| Kind | Meaning |
|---|---|
| `role` | Holds an Azure role on a scope |
| `directoryRole` | Holds an Entra role |
| `graphPermission` | An app holds a Microsoft Graph permission |
| `member`, `owner` | Is a member or owner of a group, or the owner of an app |
| `runsAs` | A resource uses a managed identity, or a Kubernetes cluster uses an app |
| `accessPolicy` | Is named in a Key Vault access policy |
| `credential` | A certificate, secret or federated credential signs in as an app |
| `peering`, `privateLink`, `dnsLink` | Network connections |
| `forwardsTo` | A load balancer passes traffic from the internet to a network interface. The setting `ports` lists the ports, or `*` for all. |

`state` is `active`, or `eligible` for a role that has to be activated first.

## What is never in it

Secret values, private keys, passwords, connection strings, app settings and the content of your data. For a client secret, only its name and dates are stored. Certificates are stored in full, but a certificate is public and doesn't contain the private key.

The queries of Sentinel rules and the conditions of Conditional Access policies are included.

## Redacted snapshots

`ezcloudmap scan --redact` replaces names, IDs, addresses and certificates, and the details of failed reads are removed. These stay, so the map and the checks still work:

- dates, locations, types and on/off settings
- names that Microsoft gives, such as built-in roles, Graph permissions, Defender plans and its own log tables
- what a role condition limits, but not the names in it. A condition with unclear quotes is hidden as a whole.
- Conditional Access values that mean the same in every tenant, such as `All`
- very wide address ranges, such as `0.0.0.0/0`. Private addresses become other private addresses, and public ones become addresses that nobody has.
- the words of a rule query that decide what the rule watches, and the tables it reads. The rest of the query is removed.

The same name always gets the same replacement inside one file, but never in two files. That means you can't compare two redacted snapshots with each other.

Redacting hides who you are. It does not hide how well you are protected, so still think before you publish one.
