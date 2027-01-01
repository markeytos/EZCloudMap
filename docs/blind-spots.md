# Blind spots

A blind spot is something that could happen in your tenant without Microsoft Sentinel telling anyone. The **Blind spots** page and `ezcloudmap report` list them in three groups.

## Logs that never reach Sentinel

For each subscription:

- Is its activity log sent to a workspace with Sentinel, and did that table get a row in the last two days?
- Is access to Key Vault, Kubernetes and Cosmos DB logged at all?
- Are the Defender plans on that match what the subscription holds?

The answer is yes, no, not used, or can't tell. "Can't tell" means that the scan couldn't read what it needs.

The Defender plans we compare are the ones for servers, containers, Key Vault, storage, App Service, Cosmos DB, SQL, and PostgreSQL and MySQL, and the one for the management API. A subscription with both a Kubernetes cluster and scale sets gets "can't tell" when the plan for servers is off. The containers plan covers a cluster's own scale sets, and the scan can't tell those from the others. The older plans for Kubernetes and for container registries count too where they are still on, each for its own service.

The number of blind spots counts only what is certain. When an area couldn't be read, the page says "at least" and names the area, and the menu shows a plus or a question mark.

## Alerts that were quietened

- Sentinel rules that are turned off
- Automation rules that close incidents by themselves
- Tables that enabled rules read, but where nothing arrived for two days

The scan sees tables that got a row in the last 30 days. `AzureActivity`, `AuditLogs` and `SigninLogs` are also reported when a rule reads them and they got nothing in that time. Any other table that stopped longer ago is not reported. A table that is only named in a comment doesn't count.

## Things no rule looks for

EZCloudMap checks that at least one enabled rule looks for each of these:

- Azure role assignments
- Entra role assignments
- new app credentials
- app permission grants
- logs being turned off
- changes to Sentinel's own rules
- changes to Conditional Access
- group membership
- network and firewall rules
- Key Vault access policies
- policies and locks
- Defender plans being turned off
- new or deleted resources

The first seven show as Medium, the rest as Low.

It looks for the right table and the right words in the rule's query. A rule can contain both and still not match, and a rule written in an unusual way can be missed. Treat this as a list to check, not as proof. Only rules with a query in the workspace are compared. Detections in other products are not read.

## "Would Sentinel have seen it?"

Each change gets one of four answers:

| Answer | Meaning |
|---|---|
| No | The log never gets there. The reason says why: no Sentinel, the log isn't sent to it, or nothing arrived for two days. |
| Probably not | The log arrives, but we found no enabled rule that looks for this change. |
| Probably | The log arrives, and an enabled rule in the same workspace looks for this change. |
| Can't tell | The scan could not read every setting it needs, the change was above the subscriptions, we don't know how Azure logs this kind of change, or the rule searches several workspaces. |

There is no plain "yes", because settings alone can't prove that a rule would fire. "Probably not" isn't a plain "no" either, because a rule can be written in a way we don't recognise.

The rule has to look for the same kind of change in the same direction. A rule about given roles doesn't count for a role that was taken away. It also has to be in a workspace that gets the log.

An Azure change above the subscriptions, such as a role on a management group, gets "Can't tell". A management group can send its own activity log somewhere, and the scan doesn't read those settings.

For changes in Entra, the scan has to know where Entra sends its audit log. That is the area "Entra log settings", and reading it takes [an optional role](../README.md#what-it-needs-to-read-and-why). Without it, every change in Entra gets "Can't tell".
