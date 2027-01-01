# Checks

`ezcloudmap report` and the **Findings** page run the same checks. Each one reads a setting from the snapshot. None of them touches your tenant.

The name in the first column is part of a finding's key, which stays the same from scan to scan.

## Access

| Check | Severity | What it finds |
|---|---|---|
| `role-root-scope` | Critical | A role that can give out roles, assigned over every subscription |
| `role-guest-admin` | High | A guest, or a group with guests in it, with such a role on a subscription or management group |
| `role-app-admin` | High | An app with such a role on a subscription or management group |
| `role-identity-admin` | High | A managed identity with such a role on a subscription or management group |
| `group-guest-owner` | High | A guest who owns a group that holds roles |
| `role-standing-admin` | Medium | A person or group that holds such a role all the time, not only when activated |
| `role-custom-assigns` | Medium | A custom role that can give out roles |
| `role-deleted-identity` | Low | A role assignment that belongs to a deleted identity |

A role with a condition that limits it doesn't count as a role that can give out roles.

## Apps and certificates

Expired credentials are ignored.

| Check | Severity | What it finds |
|---|---|---|
| `app-shared-certificate` | High, or Critical if it opens the whole tenant | Several apps that accept the same private key |
| `app-takeover` | High | An app or managed identity with an Entra role or Graph permission that lets it take over the tenant, also through a group |
| `app-guest-owner` | High | A guest who owns an app |
| `app-manages-groups` | Medium | An app or managed identity that can add members to any ordinary group, and so get the access of that group |
| `app-secret` | Medium | An app that signs in with a client secret |
| `app-self-signed` | Medium | An app that uses a self-signed certificate |
| `app-unknown-ca` | Medium | A certificate from a CA you haven't listed |
| `app-expiring` | Medium | An app whose credentials all expire within 30 days |
| `app-long-lived` | Low | A credential that lasts more than a year |

**Who issued a certificate.** The issuer name in a certificate can say anything. A certificate counts as issued by your CA only when its signature matches a CA certificate you added, with `--trust-ca` or in the dashboard. Until you add one, every certificate that isn't self-signed shows as `app-unknown-ca`.

**Shared certificates.** Certificates are compared by their key, so a renewed certificate that kept the old key still counts as the same one. Whoever steals that key from the weakest app can sign in as all of them. On the access map, a shared certificate is one box that leads to every app that accepts it. When another app starts to use a certificate that is already in use, the change list and the monitor say so.

An app registration and its enterprise application count as one app.

## Network

| Check | Severity | What it finds |
|---|---|---|
| `net-management-port` | High | A virtual machine that accepts sign-ins from any address, for example SSH or Remote Desktop |
| `net-management-port-unknown` | Medium | A virtual machine whose sign-in port is open, unless a network rule that couldn't be read closes it |
| `net-private-link-bypass` | High if open to everyone, else Medium | A service with a private link that can still be reached publicly |
| `net-open-to-all` | High for Key Vault and SQL, else Medium | A data service that any address can reach |
| `net-all-azure` | Medium | A SQL, PostgreSQL or MySQL server, or Cosmos DB, that accepts traffic from every Azure customer |
| `net-open-rule` | Medium | Network rules that allow a sign-in port from any address |
| `net-subnet-no-rules` | Low | Subnets without a network security group |

The sign-in ports are 22, 23, 445, 1433, 3306, 3389, 5432, 5985, 5986, 6379, 9200 and 27017.

**What is not read.** Security admin rules of Azure Virtual Network Manager are checked before network security groups. An "Always allow" rule opens a port that a network security group closes, and a "Deny" rule closes one that it opens. EZCloudMap reads neither, so check them yourself if you use them.

**Rules for some source ports.** The sender picks the source port. A deny rule for only some source ports keeps nobody out, so it is left out of the snapshot. An allow rule for only some counts as open.

**Web apps.** The access restrictions of the app itself are read. Those of its deployment site (SCM) and of its slots are not. Where the restrictions could not be read, the report says "not known" and not "open". An app in an internal App Service Environment has no public way in, but EZCloudMap doesn't read the environment, so it can show such an app as open.

## Data services

| Check | Severity | What it finds |
|---|---|---|
| `data-old-tls` | Medium | A service that still accepts TLS 1.0 or 1.1 |
| `data-vault-purge` | Medium | A Key Vault without purge protection |
| `data-vault-policies` | Medium | A Key Vault that uses access policies instead of roles |
| `data-storage-anonymous` | Medium | A storage account that allows public containers |
| `data-sql-passwords` | Medium | A SQL server that accepts passwords |
| `data-aks-local` | Medium | A Kubernetes cluster with its built-in admin account |
| `data-registry-admin` | Medium | A container registry with its admin user turned on |
| `data-storage-keys` | Low | A storage account that accepts account keys |
| `data-local-keys` | Low | Cosmos DB, Service Bus or Event Hubs that accept shared keys |

## Management

| Check | Severity | What it finds |
|---|---|---|
| `policy-not-enforced` | Medium | A policy assignment that reports but doesn't block |
| `policy-exemption-forever` | Medium | A policy exemption without an end date |
| `subscription-ungrouped` | Medium | A subscription directly under the top management group, when you use others |
| `group-no-lock` | Low | A resource group that holds data services and has no delete lock |

## Paths

| Check | Severity | What it finds |
|---|---|---|
| `path-internet-to-data` | Critical | The shortest way from an open sign-in port to data, secrets or the whole tenant |

An open network alone does not count as a path, because a visitor would still have to sign in.

## What counts as taking over the tenant

These Entra roles: Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator, Hybrid Identity Administrator, Security Administrator, Domain Name Administrator, External Identity Provider Administrator, Partner Tier1 Support and Partner Tier2 Support. A role that is limited to one app or one administrative unit does not count. An Application Administrator of one app still leads to that app on the map.

These Graph permissions: `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory`, `RoleEligibilitySchedule.ReadWrite.Directory`, `PrivilegedAccess.ReadWrite.AzureAD`, `PrivilegedAssignmentSchedule.ReadWrite.EntraAppRole`, `PrivilegedAccess.ReadWrite.AzureADGroup`, `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup`, `PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup`, `UserAuthenticationMethod.ReadWrite.All`, `UserAuthMethod-TAP.ReadWrite.All`, `UserAuthMethod-Passkey.ReadWrite.All`, `UserAuthMethod-QR.ReadWrite.All`, `EntitlementManagement.ReadWrite.All`, `Policy.ReadWrite.PermissionGrant`, `Directory.ReadWrite.All`, `Domain.ReadWrite.All` and `Domain-InternalFederation.ReadWrite.All`.

A custom Entra role counts when it may change the credentials, the owners or every property of apps, or consent to permissions for the whole tenant. Consent under the policies `microsoft-application-admin` and `microsoft-user-default-…` does not count, because those leave out the strong permissions.

## What counts as managing groups

These can add members to ordinary groups, but not to groups that can hold Entra roles. That is why `app-manages-groups` is a check of its own.

Entra roles: Directory Writers, Groups Administrator, Identity Governance Administrator, Intune Administrator, Knowledge Administrator, Knowledge Manager, User Administrator and Windows 365 Administrator.

Graph permissions: `Group.ReadWrite.All` and `GroupMember.ReadWrite.All`.

A custom Entra role counts when it may change the members, the membership rule, the owners or every property of groups. If it is limited to one group, it leads to that group only.

## Who can reset whose password

Helpdesk Administrator, Password Administrator, Authentication Administrator and User Administrator can set a new password for people without an admin role. Some can also do it for people with a harmless role, such as Reports Reader. The map follows [Microsoft's table](https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions#who-can-reset-passwords). The permission `User-PasswordProfile.ReadWrite.All` and custom roles that may update passwords count as well.

Nobody in a group that can hold Entra roles is included, and neither are the owners of such a group. People whose role is limited to one app or administrative unit are left out too, because Microsoft doesn't say how those are treated.

Security Operator and Entra SOC Identity Responder can only do it for people without an admin role. Microsoft doesn't say whether a role that someone still has to activate protects their password. The map assumes it doesn't.
