# Monitoring and alerts

The monitor scans your tenant every hour and reports what is new. It runs in your own subscription, as an Azure Functions app or as a Kubernetes job.

## How it works

1. The first scan that can read your tenant becomes the **baseline**: what you consider normal.
2. Every later scan is compared with the baseline. Each change is written to the log once. If it goes away and comes back, it is written again.
3. On the site, an approver can accept a single change with a reason, or make the newest scan the new baseline.

The first scan does not judge what it finds. Problems that were already there, such as a shared certificate, are on the **Findings** page and don't raise an alert. Open it after the first scan. There are two exceptions, reported from the first scan on: who can read the monitor's own storage, and who can open its site.

If a scan is cut off, the next one reports its changes. You may see a change twice, but you won't miss it for that reason.

### Until it has access

There is no baseline until the monitor can read Azure resources, Azure roles, Entra apps and certificates, Entra users and groups, and Entra roles. Until then it stores its scans and reports **no changes**. It writes one line that says what it is waiting for, and the site shows the same. As soon as a scan can read all five, that scan becomes the baseline by itself.

If a scan could read only part of one of them, the monitor waits for the next scan, because it may have been a passing failure. If the same gap is still there, it starts anyway and tells you what it can't watch. It also starts after five scans that each missed something else.

### Areas that can't be read

An area the scan can't read is not watched. You get one line when that starts, and another if more of it goes missing.

An area that is missing from the baseline stays unwatched, even when a later scan can read it. To watch it, approve a newer scan as the baseline. If the scan you approve has gaps of its own, you have to confirm that you accept them. A scan that found no resources, no Azure roles or no Entra roles can't become the baseline.

**Scan coverage** on the site lists everything that isn't watched right now.

Some Microsoft 365 groups hide their members. Reading those takes one more Microsoft Graph permission, `Member.Read.Hidden`, which the setup doesn't ask for. If such a group holds access and comes back empty, it is listed here as not read.

While roles, groups or apps can't be read that the baseline does have, a change about a person, group or app that is no longer found stays open. If its access goes away and comes back during that time, you get no second alert.

A role that was given and taken away between two scans doesn't show up. It is only in the logs of Azure and Entra.

### Things newer than the baseline

Every scan is compared with the baseline. Something that isn't in it, such as a new group or a new vault, is also compared with the scan before. You hear when someone joins that group, or opens or deletes that vault, even if you never approve a new baseline.

These lines come once, and only as an alert. The **Changes** page compares with the baseline, so it shows the new group or vault as one change. If the scan before couldn't read that part, such a change goes unseen. Approve a newer scan as the baseline now and then, so that everything is compared with something you looked at.

### Deleted and restored accounts

Deleting a user, group or app doesn't delete the access it was given. You get a Low alert when it is deleted, and a High one when it is restored and can be used again. Four things to know:

- A restored app's own certificates and secrets are listed as new, so look at them before you approve.
- If an account is restored while disabled and enabled later, you get one alert for each step. For the second one, a Sentinel rule that looks for either step counts as watching.
- A restored group is listed once, without its members.
- An account in the baseline that is disabled, or restored while disabled, and then enabled is back to what you approved. Enabling it raises no alert.

### After an update

A new version can read more than the old one. Its first scan may then list things as new that were there all along, or as gone when nothing changed, such as an owner that the old version didn't look for. Go through that list once, then approve the scan as the baseline.

## Log lines

| Line starts with | Meaning |
|---|---|
| `EZCloudMap change` | Something differs from the baseline. The line holds the severity, the change, who made it, and whether Sentinel would have seen it. |
| `EZCloudMap lost view` | Something can't be read, so it isn't watched: an area of the tenant, the monitor's own storage, or who can open its site. Someone may have taken away a permission. |
| `EZCloudMap storage access` | Someone other than the monitor can read its storage. Critical if they can use the encryption key as well, High if they can't. Also Critical when a stored record was changed or was not written by EZCloudMap. |
| `EZCloudMap portal access` | Someone was given a role on the site, or Entra now lets people without a role sign in to it. The site still refuses those. Only on Azure. |
| `EZCloudMap scan done` | The scan finished. If it ends with "nothing is watched yet", the monitor is still waiting for access. If this line stops coming, nothing is being watched. |

The first check lists everyone who can already open the site, in one line. Make sure you know all of them. After that you only hear about new ones. Approvers find the whole list under **Who can see this**.

## Who made a change

For each new change, the monitor looks in the Azure activity log or the Entra audit log for who did it. The change line then holds one of these:

- **A name and a time.** For a changed setting, the name is the only one the log shows changing that resource. Azure logs that a resource was changed, but not always which setting.
- **"Not certain"** and the names that fit.
- **"Unknown"** and why. Azure's logs can be minutes behind, a permission can be missing, or the search took too long.

The alert never waits for a name. It goes out either way.

The name is the account or app that signed in. It doesn't prove who was at the keyboard. If the account was stolen, this is the account, not the thief.

This needs `AuditLog.Read.All` for changes in Entra. For changes in Azure, the Reader role is enough.

## On Azure

[deploy/azure](../deploy/azure) sets up everything. Its [README](../deploy/azure/README.md) has the steps, and says [how fast each alert is and what it misses](../deploy/azure/README.md#alerts). You get an email for:

- a new change, of Medium severity or higher unless you choose otherwise
- a lost view
- someone who can read the storage
- someone who was given a role on the site
- no finished scan for three hours
- someone other than the app who opened the stored records or replaced the app's code in storage
- someone other than the app who used, or tried to use, the encryption key, or who made a new version of it
- a role given or activated in the monitor's resource group, or one that can be activated later
- something else that can run code in that resource group, such as a virtual machine or a data factory
- a change to the app, its identity, its storage or its key vault
- a change to its logs or alerts

The last four come from the Azure activity log, so they don't wait for the next scan.

Confirm your email address first. Azure sends a code to a new alert address, and no alerts arrive until you enter it. The [install steps](../deploy/azure/README.md) say where.

After the install, run [Grant-EZCloudMapAccess.ps1](../deploy/azure/Grant-EZCloudMapAccess.ps1) once. Until then nobody can open the site, and the scans can't read your tenant.

### Who can open the site

Only people and groups you give a role. Everyone else in your tenant is refused, first by Entra and then by the app, which checks the role on every request.

| Role | Can |
|---|---|
| Reader | See the map, findings and changes |
| Approver | The same, and approve changes, start a scan, add CA certificates and see who can open the site |

- A session lasts one hour, so someone you remove is out within an hour.
- You can also limit the site to your own IP addresses.
- Multifactor sign-in is **not** set up for you. You add it yourself with a Conditional Access policy.

[Who can open the site](../deploy/azure/README.md#who-can-open-the-site) has the steps for all of these.

## On Kubernetes

[cronjob.yaml](../deploy/kubernetes/cronjob.yaml) runs the monitor every hour. The container has no shell, runs without rights, and never writes to its own disk. It uses [workload identity](https://learn.microsoft.com/azure/aks/workload-identity-overview), so there is no password to store.

You need:

- **A managed identity** with a federated credential for the service account `ezcloudmap` in the namespace `ezcloudmap`
- **The read permissions** listed in the [README](../README.md#what-it-needs-to-read-and-why)
- **A storage account** with a blob container, and the role **Storage Blob Data Contributor** on that container for the identity. Turn off account keys and public containers.
- **A Key Vault key** of type RSA, and the role **Key Vault Crypto Service Encryption User** on that key for the identity. Turn on purge protection. Without the key, the records can never be read again.

Fill in the values in angle brackets, then:

```
kubectl apply -f deploy/kubernetes/cronjob.yaml
kubectl create job first-scan --namespace ezcloudmap --from cronjob/ezcloudmap-monitor
kubectl logs --namespace ezcloudmap job/first-scan --follow
```

The Kubernetes version has no site, so you can't approve changes. The first baseline stays. To start over from today, point the job at a new, empty container.

It also has **no built-in alerts**. It writes log lines as JSON, and nobody gets a message until you set that up. Send the pod's logs to your log system and add:

1. an alert for each of the lines `EZCloudMap change`, `EZCloudMap lost view` and `EZCloudMap storage access`
2. an alert when `EZCloudMap scan done` has not appeared for three hours
3. diagnostic settings on the storage account and the key vault, with an alert when anyone but the monitor's identity reads a blob or uses the key
4. an activity log alert for new role assignments on the resource group that holds them, and for roles that can be activated later

[alerts.bicep](../deploy/azure/alerts.bicep) has queries you can start from. The ones for log lines read the table `AppTraces`, so change that to the table your pod logs go to.

## How the stored scans are protected

The monitor encrypts every record itself before it writes it to storage. Each record has its own key, and that key is locked with a key from your Key Vault. Storage encryption by Azure comes on top of that.

What that does:

- **Someone who can only read the storage** sees encrypted content. They also see the names of the files, which contain the time of each scan, baseline and approval.
- **Someone who edits, renames or swaps a record** is noticed. The monitor refuses the record, leaves it out, and reports it as Critical.
- **Someone who can read the storage and use the key** can read everything. Keep those two rights apart, and give neither to people.
- **Someone who can give out roles** on the storage and the vault can give themselves both. Watch role assignments there.

What it doesn't do:

- **It doesn't prove who wrote a record.** Locking a record takes only the public half of the key. Someone who can write to the storage and knows that half could add a made-up record that opens normally.
- **Logs and alert emails are readable text.** They name people, apps and resources. Anyone who can read the log workspace, or the pod's logs, can read them.
- **Files that a person saves are not encrypted.** That includes everything written by `ezcloudmap scan`, `report`, `sample` and `threat-model`, and every file saved from the dashboard.

Records are written once and never changed. Add an immutability policy to the container so that nobody else can change or delete them either. The Azure deployment does this.

**Keep every version of the key.** New records use the newest version, and older ones still need theirs. If no stored baseline can be opened, the scan fails. It doesn't quietly start over with a new one.

### Who can read the storage

Every scan works out who can read the monitor's own storage: through a role at any level, through a group, through a role they can activate, through account keys, or by running as the monitor's identity.

**Who can see this** on the site also lists people who can only use the key, and people who could let themselves in, for example because they can give out roles. Those two lists don't raise an alert, so look at them now and then.

## What the alerts can't tell you

- A change that is made and undone between two scans is not seen.
- An area the scan can't read is not watched. Look at **Scan coverage** now and then.
- Someone who controls the monitor's resource group can turn off its alerts, or read the scans as the monitor. Limit who holds roles there, and above it.
