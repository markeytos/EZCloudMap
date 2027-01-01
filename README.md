# EZCloudMap

See who can access what in your Azure tenant, and how they got that access.

EZCloudMap reads your tenant and writes one file, called a snapshot. From that file it answers questions such as:

- Who can get to this Key Vault, and through which group, app or managed identity?
- What can the internet reach, and where does that lead?
- Which apps use certificates, which CA issued them, and do several apps share one?
- What changed since last week, and would Microsoft Sentinel have noticed?
- Which settings should we fix first?
- What are the threats to this resource group, and can I get a diagram of them?

It only reads. It never changes anything in the tenant it scans.

## Try it in three steps

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download), version 10.0.400 or later. You don't need an Azure account for this part, because it uses a made-up tenant.

**1. Get the command line tool.** Run this in a copy of this repository:

```
dotnet pack src/EZCloudMap.Cli --output out
dotnet tool install --global EZCloudMap --add-source ./out
```

Released versions are also on NuGet. For those, `dotnet tool install --global EZCloudMap` is enough.

**2. Make the sample files and read the report.**

```
ezcloudmap sample --out sample
ezcloudmap report sample/sample-current.json --baseline sample/sample-baseline.json --trust-ca sample/sample-ca.cer
```

**3. Open the dashboard.**

```
dotnet run --project src/EZCloudMap.Viewer --launch-profile http
```

Go to http://localhost:5199. It starts with the sample tenant.

## Scan your own tenant

Sign in with the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), then scan:

```
az login
ezcloudmap scan --out my-tenant.json
```

Open the file in the dashboard under **Open a snapshot**, or run `ezcloudmap report my-tenant.json`.

The scan can only see what your account can see. For the full picture, use an account with **Reader** on your top management group and **Global Reader** in Entra. The scan ends with a list of areas and says which ones it could not read completely. The Azure CLI's own sign-in isn't allowed to read who can activate an Entra role, so the area "Eligible Entra roles" can be denied even for an administrator.

> **Store snapshots safely.** A snapshot is readable text that describes your security setup. The tool does not encrypt the files it writes for you. Add `--redact` to replace names, IDs, addresses and certificates before you show a file to someone else.

## All commands

| Command | What it does |
|---|---|
| `ezcloudmap scan` | Reads the tenant and writes a snapshot. `--redact`, `--tenant <ID>`, `--cloud usgov` |
| `ezcloudmap report <file>` | Lists findings, blind spots and, with `--baseline <older file>`, changes. `--trust-ca <file>` names a CA you trust. |
| `ezcloudmap threat-model <file>` | Draws a data flow diagram and lists its threats. `--trust-ca <file>` names a CA you trust. See [threat models](docs/threat-models.md). |
| `ezcloudmap monitor` | Scans once, logs what is new, and stores the scan encrypted. See [monitoring](docs/monitor.md). |
| `ezcloudmap sample` | Writes the made-up tenant used above. |

In a pipeline, `ezcloudmap report my-tenant.json --fail-on high` exits with code 2 when a finding or a change is High or Critical.

## Keep watching

The monitor scans every hour, compares the result with a baseline, and raises an alert when something new changes. It runs in your own subscription. Nothing is sent to us or anyone else.

- **Azure Functions:** see [deploy/azure](deploy/azure).
- **Kubernetes:** see [deploy/kubernetes/cronjob.yaml](deploy/kubernetes/cronjob.yaml).

[Monitoring and alerts](docs/monitor.md) explains both, and how the stored scans are encrypted.

The Azure version comes with its own site. Being in your tenant is not enough to open it: only people and groups you give a role get in. [Who can open the site](deploy/azure/README.md#who-can-open-the-site) has the steps.

## What it needs to read, and why

All of these are read-only.

| Access | Where | Why |
|---|---|---|
| Reader | Your top management group | Resources, role assignments, policies, locks, logging settings, Defender plans, Sentinel rules, and the time of the last row in each Sentinel table. The monitor also reads the activity log, to say who made a change. |
| Reader (optional) | `/providers/microsoft.aadiam` | Where Entra sends its own audit and sign-in logs |
| `Directory.Read.All` | Microsoft Graph | Names of users, groups and apps, and the members and owners of groups that hold access |
| `Application.Read.All` | Microsoft Graph | Certificates, the dates of secrets, owners and Graph permissions of apps |
| `RoleManagement.Read.Directory` | Microsoft Graph | Who holds an Entra role, and who can activate one |
| `Policy.Read.All` | Microsoft Graph | Conditional Access policies: whether they are on, who and what they apply to, and what they require |
| `AuditLog.Read.All` | Microsoft Graph | Who made a change in Entra. Only the monitor uses it. `ezcloudmap scan` and `report` don't. |

The Graph permissions are for the monitor's identity. A person who scans by hand uses their own rights.

If one is missing, the scan still runs. It marks the area as partial or denied, and it does not report things in that area as removed. Without the optional role, the area "Entra log settings" is denied, and EZCloudMap can't tell if Sentinel would see a change in Entra. Without `AuditLog.Read.All`, a change in Entra is still reported, but not who made it.

On Azure, [Grant-EZCloudMapAccess.ps1](deploy/azure/Grant-EZCloudMapAccess.ps1) gives the monitor all of these. It adds the optional role only when you run it with `-IncludeEntraLogSettings`.

## Where your data stays

- **Command line:** the snapshot is written to your disk. The tool talks only to Azure Resource Manager, Microsoft Graph, Log Analytics and the Microsoft sign-in page. `ezcloudmap monitor` also talks to your own storage account and key vault.
- **Dashboard:** files you open stay in that browser tab. The page's security policy blocks it from sending anything to another site.
- **Monitor:** scans are encrypted with your own key and stored in your own storage account. Its log lines and alert emails are readable text.
- EZCloudMap has no usage tracking.

A snapshot holds names, IDs, roles, public certificates and the settings that matter for access. It never holds secrets, keys, passwords or the content of your data. [The snapshot format](docs/snapshot-format.md) lists it all.

## What it can't see

- **Access inside a service.** SQL users, Kubernetes roles, Cosmos DB's own data roles, shared access signatures and the sign-in inside your apps are not read.
- **Everything apps were allowed to do for users.** It reads the permissions an app holds by itself in Microsoft Graph. It does not read delegated consent or permissions on other APIs.
- **Whether Conditional Access protects you.** Policies are read, and a change to one is reported. EZCloudMap doesn't judge what they say, so a policy that leaves out the wrong person is not a finding.
- **Your real network.** Exposure is worked out from Azure settings. No port is scanned, and a firewall appliance in the way is not taken into account.
- **Between two scans.** Something that was added and removed within the hour leaves no trace in a snapshot.
- **Certainty about Sentinel.** It can prove that Sentinel would miss a change. It can only say that Sentinel would *probably* see one.

## More

- [Every check](docs/checks.md)
- [Blind spots](docs/blind-spots.md)
- [Threat models](docs/threat-models.md)
- [Monitoring and alerts](docs/monitor.md)
- [Snapshot format](docs/snapshot-format.md)
- [Contributing](CONTRIBUTING.md) and [reporting a security problem](SECURITY.md)

Looking for the original PowerShell script? It stays available as [legacy CloudWatcher](https://github.com/markeytos/CloudWatcher).

[MIT license](LICENSE)
