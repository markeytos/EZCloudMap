# Security

## Report a problem

Please don't open a public issue for a security problem. Use **Report a vulnerability** on the **Security** tab of this repository. Only the maintainers can read it.

Tell us what an attacker could do and how to repeat it. Please don't attach a snapshot of a real tenant. The output of `ezcloudmap sample` is usually enough.

Fixes go into the latest release. Older versions don't get updates.

## What EZCloudMap promises

- The scanner only reads from your tenant.
- The dashboard sends nothing to another site. Its security policy makes the browser enforce that.
- No scan, name or usage data is sent to the maintainers.
- The monitor encrypts every scan before it stores it.
- The installed site gives data only to people who were given a role on it.

If you find a way around one of these, we treat it as a security problem.

[What the encryption does and doesn't do](docs/monitor.md#how-the-stored-scans-are-protected) lists the limits we know about.

## Files you save are not encrypted

Snapshots, reports and threat models that you save yourself are readable by anyone who gets the file. Keep them where you keep other sensitive documents, and delete them when you are done.
