# Contributing

Thank you for helping. Please open an issue before you start on something large, so we can agree on the approach first.

## Build and test

You need the .NET 10 SDK, version 10.0.400 or later.

```
dotnet build EZCloudMap.slnx
dotnet test EZCloudMap.slnx
```

To see the dashboard:

```
dotnet run --project src/EZCloudMap.Viewer --launch-profile http
```

Then open http://localhost:5199. The sample tenant covers most features, so you rarely need a real one.

## Where things are

| Folder | What it holds |
|---|---|
| `src/EZCloudMap.Core` | The scanner, the snapshot, the checks, the access map and threat models |
| `src/EZCloudMap.Cli` | The `ezcloudmap` command |
| `src/EZCloudMap.Viewer` | The dashboard |
| `src/EZCloudMap.Monitoring` | The monitor: comparing with the baseline, encrypting and storing scans, who made a change, and who can get at the monitor itself |
| `src/EZCloudMap.Functions` | The monitor and its site as an Azure Functions app |
| `tests` | One project for the Functions app, and one for everything else |
| `deploy` | Azure and Kubernetes deployments |

## Rules

- The scanner only reads. Never add a call that changes a tenant.
- Every change comes with tests. They use made-up data and never call Azure.
- Never put data from a real tenant in an issue, a test or a pull request. That includes redacted snapshots.
- If the scan can't know something, say so. Don't guess, and don't let missing permissions look like good news.
- Use explicit types, not `var`. Write names that explain themselves. Comment only on why, not on what.
- When you add a check, also add it to [docs/checks.md](docs/checks.md).
- The alerts search for the start of each log line. If you change one in `MonitorManager.cs`, change [alerts.bicep](deploy/azure/alerts.bicep) and [docs/monitor.md](docs/monitor.md) too.
