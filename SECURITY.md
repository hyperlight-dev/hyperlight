# Security policy

## Reporting security issues

[Report suspected vulnerabilities privately on GitHub](https://github.com/hyperlight-dev/hyperlight/security/advisories/new).
If in doubt, report privately. Do not open a public issue or pull request.

Please submit one issue per report, preferably in English. Include what you know:

* Affected versions or commits, platform, hypervisor and enabled features.
* Steps to reproduce the issue or a link to the relevant code.
* Who can trigger it and what they can affect.

The [Security Response Team](GOVERNANCE.md#security-response-team) aims to
acknowledge reports within three business days. We use the private report to
share progress and coordinate disclosure with you.

## Supported versions

We provide security fixes for the latest minor release line. We also welcome
reports affecting `main`. We fix vulnerabilities in development builds
before the next official release.

## Classifying reports

A bug that violates a [security requirement](docs/threat-model.md#security-requirements)
is a vulnerability. This applies to supported optional features as well as
default builds. Memory unsafety reachable through a safe public Rust API also
qualifies, even if no guest is involved.

We use ordinary issues for bugs and hardening with no security impact.

## Disclosure and CVEs

We assess reports and prepare fixes privately. We may coordinate with
affected downstream projects and service operators before disclosure.

We publish [security advisories on GitHub](https://github.com/hyperlight-dev/hyperlight/security/advisories)
for vulnerabilities that affect a supported release at the time of the report.

We request a CVE for each such vulnerability unless one already covers it.
If the request is declined, we still publish the advisory.
