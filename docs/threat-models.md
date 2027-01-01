# Threat models

EZCloudMap can draw a data flow diagram of a subscription or resource group and list its threats. Use it as the starting point for a threat modelling session, so nobody has to begin with an empty page.

## In the dashboard

Open **Threat model** and pick a subscription or resource group. Select a box or an arrow to see only its threats. Three buttons save the model:

| Button | File | Good for |
|---|---|---|
| Save picture | SVG | Documents and slides |
| Save as Markdown | Markdown with a Mermaid diagram | A repository or wiki. GitHub draws the diagram. |
| Save for Threat Dragon | JSON | Editing the model and writing down decisions in [OWASP Threat Dragon](https://www.threatdragon.com) |

## On the command line

```
ezcloudmap threat-model sample/sample-current.json --scope rg-payments --out threat-model.md
ezcloudmap threat-model sample/sample-current.json --scope rg-payments --format threat-dragon --out threat-model.json
```

- `--scope` takes a name or an ID. Leave it out to list what you can pick. If two have the same name, use the ID.
- `--format` is `markdown` (the default) or `threat-dragon`.
- `--out` is the file to write. Without it, the model is printed.

The picture can only be saved from the dashboard.

These files are not encrypted, and they describe how your systems could be attacked. Store them safely.

## Reading the diagram

- **Rectangles** are people, groups and apps. **Rounded boxes** are services. **Two lines** mark a data store. **Blue boxes** are app certificates. In the Markdown file they have six sides, and in Threat Dragon they look like the other rectangles.
- **Dashed boxes** are trust boundaries: the outside, people and apps in Entra, app certificates, and each resource group.
- **Arrows** show who can reach data or take control, and what the internet can reach. Access that only lets someone change settings is not drawn. It becomes a question instead, and it is still on the access map.
- Access of a managed identity is drawn from the service that runs as it.
- **Groups:** people who get in through a group are one box, the group. An app or service in a group has its own arrow, which names the group.
- A role that has to be activated first says so on its arrow.

If the scan couldn't read everything that matters for a model, the page, the Markdown file and the Threat Dragon file name the missing areas. The saved picture only says that it is incomplete. Fix the access and scan again before you rely on it.

To stay readable, the diagram holds at most 20 resources, 10 people, groups and apps from outside the scope, and 10 certificates. Resources with an arrow come first, and then those with the most findings. The model says how many items are not drawn. That number covers resources, people, groups, apps and certificates, also those that only lead to a resource that isn't drawn. Pick a resource group instead of a subscription to see more.

## App certificates

Each app in the diagram is linked to the certificates it signs in with. A certificate's box shows:

- its subject
- who issued it: your CA, itself, or a CA we don't recognise
- how many apps accept it, if there is more than one
- when it expires

Certificates with the same key are one box, because whoever has that key can use all of them. Expired certificates are left out.

The scan lists a threat for a certificate that is shared, self-signed, from an unknown CA, valid for more than a year, or about to expire with nothing to replace it. Two questions are left for you: where the private key is kept and who can read it, and how you would replace the certificate if the key leaked.

Your own CA is only recognised after you name it: in the dashboard, or with `--trust-ca <file>` for the `threat-model` command.

## Two kinds of threats

Every threat belongs to one of the six STRIDE categories: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege.

- **Found by the scan.** The snapshot proves it. It has a severity, a reason and a fix. Most come from the [checks](checks.md).
- **Questions for your team.** A scan can't know the answer, for example "How long would it take to restore this vault?" Questions have no severity. In Threat Dragon it shows as TBD.

Two questions come from gaps in the picture:

- **Should these people be able to change this resource?** They can change its settings, but the scan found no direct way from there to the data, so there is no arrow.
- **Can the internet reach this resource?** The scan couldn't read its network settings, or doesn't know this type of resource. No arrow from the internet doesn't mean it is closed.

The model only knows what is in the snapshot. It doesn't know what your services do for your business, which data is sensitive, or what runs outside Azure. Add those yourself.
