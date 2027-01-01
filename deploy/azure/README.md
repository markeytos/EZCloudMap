# EZCloudMap on Azure

One resource group holds everything: a function app, storage, a key vault, a log workspace and the
alerts. There are no passwords or client secrets. Keytos has no access to any of it.

| File | What it is |
|---|---|
| `main.bicep`, `alerts.bicep` | The install |
| `createUiDefinition.json` | The form people fill in on the Azure portal |
| `Grant-EZCloudMapAccess.ps1` | Gives read access and sets up sign-in, after the install |
| `../../scripts/Build-Package.ps1` | Builds `artifacts/package` and `artifacts/marketplace.zip` |

## Install

1. Build the package with `./scripts/Build-Package.ps1` and put the `artifacts/package` folder on any
   HTTPS address. The template loads `app.zip` from the folder it came from.
2. Deploy it:

   ```powershell
   az deployment group create --resource-group rg-ezcloudmap --template-uri https://<address>/mainTemplate.json --parameters alertEmail=security@example.com allowedIpRanges="203.0.113.0/24"
   ```

   `allowedIpRanges` is who can reach the site. Use `""` for any address.
3. Azure sends a code to the alert address. **Enter it within 30 minutes**, or the alerts may never arrive.
   If it has expired, open the action group `<app name>-alerts` in the portal and select **Resend**. An
   address that was confirmed in your tenant before doesn't get a code.
4. Download `Grant-EZCloudMapAccess.ps1` from the `accessScript` output and run the command in the
   `nextStep` output. It lists every permission it asks for; add `-WhatIf` to see the steps without
   changing anything. You get alerts from this step, because it changes the app's sign-in settings, and the
   next scan lists who can open the site. If they don't arrive, check step 3.
5. [Require multifactor sign-in](#require-multifactor-sign-in) for the site.

**Until step 4 is done, EZCloudMap watches nothing.** The site answers everyone with an error. The scans run
every hour, but can't read your tenant, so you get no alerts about changes. The first scan that can read it
becomes the baseline. If something important fails in that scan, the baseline waits for the next one. The
alerts about the app's own storage, key and resource group work from the start.

Flex Consumption isn't in every region. The form only offers regions that have it. To see them yourself, run
`az functionapp list-flexconsumption-locations`. The form is for the public cloud only.

## Update

Deploy the new version with the values you used before, plus the ones the access script printed at the end:

- `signInClientId`. Without it, the site closes until you run the script again. The script then asks you to
  confirm the sign-in app with `-TrustedSignInApp`, because someone else could have prepared one.
- `allowedIpRanges`. The deployment stops if you leave it out, so an update can't open the site by accident.
- `historyPolicyLocked=true` if you have locked the history policy. Azure refuses to write a locked policy
  again, so the update fails without it. To keep history longer after locking, extend the policy on the
  container yourself. Azure allows that five times.

An update writes all settings again, so expect several alerts. The first scan after it can also list things as new that [the old version didn't read](../../docs/monitor.md#after-an-update).

## Who can open the site

Nobody, until you give them a role. Being in the tenant is not enough: Entra refuses to sign in anyone
without a role, and the app checks the role again on every request.

| Role | Can |
|---|---|
| Reader | See the map, findings and changes |
| Approver | The same, and accept changes, start a scan and add CA certificates |

```powershell
./Grant-EZCloudMapAccess.ps1 -SubscriptionId <id> -ResourceGroup rg-ezcloudmap -AppName <app name> -Approver dana@example.com -Reader "Security team"
```

- **Groups** work by exact name or object ID. They need Entra ID P1. Only direct members get in, not the
  members of groups inside the group. Whoever manages the group decides who sees your map.
- **The first time**, you become an Approver if you don't name one. After that, the script only adds who you
  name.
- **Owners of the sign-in app** can let people in without having a role themselves. Whoever runs the script
  first becomes one. The script lists them at the end. Remove the ones who shouldn't be, in Entra under Owners.
- **Custom domains:** add yours to the app in Azure, then run the script again so that sign-in works there.
  The script removes every other sign-in address.
- **To take access away**, remove the person under Enterprise applications, `EZCloudMap (<app name>)`, Users
  and groups. A session lasts one hour, so they are out within an hour. Everyone else is signed in again
  without noticing when they open or reload a page, as long as their Entra session is valid.
- **IP addresses:** `allowedIpRanges` applies to the site and to the address code is published to. Scans and
  alerts don't need it. The code pages in the Azure portal only work from an allowed address.

### Require multifactor sign-in

The script can't do this, because the Azure CLI isn't allowed to change Conditional Access. You need Entra ID
P1 and the Conditional Access Administrator role. Security defaults must be off.

1. In Entra, open **Conditional Access** and choose **New policy**.
2. **Users:** all users, except your emergency access accounts.
3. **Target resources:** the app `EZCloudMap (<app name>)`. The script prints the exact name.
4. **Grant:** require multifactor authentication. If you manage devices with Intune, also require a compliant
   device, and choose **Require all the selected controls**.
5. Set **Enable policy** to **On** and open the site in a private window to try it.

## How the data is protected

- The app encrypts each record with a key from its own key vault before storing it. The key can't be
  exported, and only the app's identity may use it. Azure Storage then encrypts twice more by itself.
- Records have their own storage account. The app can add records there, but can't change the policy that
  protects them.
- Storage account keys, anonymous access, and publishing with a password are turned off.
- Nobody can change or delete a record for `historyDays` days. The policy is not locked, so an owner can
  still remove it, which sends an alert. To make that impossible, lock the policy on the `history`
  container. A lock can't be undone, and [updates](#update) then need `historyPolicyLocked=true`.
- The storage accounts don't use the vault key for Azure's own encryption. The records are already
  encrypted with it, and the app would stop starting whenever the vault can't be reached.
- Logs and alert emails contain readable names. Azure lets anyone with Reader on this resource group read
  the logs, so keep that list short.

## Alerts

| Alert | How fast |
|---|---|
| A change, or a part of the tenant that can't be scanned any more | At the next scan |
| Someone can read the app's storage directly, through a role given at any level | At the next scan |
| A role given on the site, or people without a role can sign in to it | At the next scan |
| A role given or activated on this resource group or anything in it, or one that can be activated later | Minutes |
| The app, its sign-in, its allowed addresses, its identity, storage or vault changed, or the storage keys requested | Minutes |
| Logs or alerts changed or paused | Minutes |
| Something else that can run code created or changed in this resource group, such as a virtual machine or a data factory | Minutes |
| Someone other than the app opened a record, or replaced the app's code in storage | 5 to 15 minutes |
| Someone other than the app used the key, or added a new version of it | 5 to 15 minutes |
| No scan finished for three hours | 1 hour after that |

They don't see everything:

- Someone who can use the key but not read the storage has nothing to decrypt, so that sends no alert. The
  site lists them under **Who can see this**.
- A role or a membership that was given and taken away between two scans isn't reported.
- Each alert is its own email, and Azure sends at most 100 an hour to one address. Someone who causes a flood
  of small changes can hold back the email that matters. The site still lists everything.
- A role given on the subscription or a management group shows up only at the next scan.
- **Another resource can use the app's identity.** Someone with Contributor on this resource group can attach
  the identity to, say, a virtual machine and read the records as the app. The storage alert can't tell them
  apart. A new resource in this group sends an alert within minutes. One in another group is only reported by
  the next scan, if it still exists then.
- Someone who publishes new code straight to the function app acts as the app, and that doesn't show up
  in the activity log. Keep Contributor and Website Contributor on this resource group to very few people.
- Someone who can change the alerts can silence them. The change itself should still send an alert, but don't
  rely on that alone. A rule that pauses alerts can also be created outside this resource group, and that
  isn't reported.
- The key alert leaves out requests that Key Vault answers with 401. Those come without a valid identity, and
  every client starts with one.
- Blob changes made while a diagnostic setting was removed are not logged. Removing it sends an alert.

### If Microsoft Defender scans your storage for malware

Defender opens every new record to scan it, and each time sends an alert. The records are encrypted, so there
is nothing in them for it to find. Choose one:

- In Defender for Storage, exclude the prefix `history/` on the account whose name starts with `ezcmh`.
- Deploy with `malwareScannerObjectId` set to the object ID of the `StorageDataScanner` identity in your
  subscription. Reading and tagging records by that one identity is then not reported. Anything else it does
  still is.

## Uninstall

Delete the resource group. If Azure refuses because of the storage account, delete the immutability policy
on the `history` container first. Azure keeps the key vault's name for 90 days, so set `nameSuffix` to
something new if you install into a resource group with the same name. Then delete the app registration
`EZCloudMap (<app name>)` in Entra, and the Reader role on the management group. Entra keeps a deleted app
registration for 30 days. To use the same app name again before that, also delete it under Deleted
applications.

## Marketplace listing

Upload `artifacts/marketplace.zip` as an Azure Application, managed application plan, with:

- price $0
- no publisher management access, and no authorizations
- customer access turned on and no resource lock, so that customers can run step 4
