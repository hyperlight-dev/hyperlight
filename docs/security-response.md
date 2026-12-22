# Security response checklist

## Receiving private reports

Each Security Response Team member must have repository admin or
organization security manager access and
[enable email notifications for private reports](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository#configuring-notifications-for-private-vulnerability-reporting).

## Handling a report

The Security Response Team assigns one maintainer to coordinate each report
through disclosure.

1. Triage. Acknowledge the private report within three
   business days. Assess the impact with applicable security controls enabled.
   Identify affected configurations and versions.
   Check both `main` and the releases supported when the report arrived.
   Record the [classification](../SECURITY.md#classifying-reports) and rationale in the
   report. If the report does not describe a vulnerability, explain the
   decision to the reporter and close the report. Otherwise, use CVSS to
   assess severity. If unsupported releases are affected, explain the
   upgrade path to the reporter. If neither `main` nor a release supported
   at intake is affected, close the report.
2. Fix privately. Develop any needed fixes in the GitHub advisory's private
   fork. Test each fix, add a regression test and have another maintainer
   review the changes. If no supported release was affected at intake,
   merge the fix before the next official release, notify the reporter
   and close the report. Skip the remaining steps.
3. Prepare disclosure. Draft a GitHub security advisory describing the
   vulnerability, its impact, affected versions and what users should do.
   Request a CVE unless one already covers the issue. Publish the advisory
   even if the CVE request is declined.
4. Release. Multiple vulnerabilities may be fixed in one patch release.
   Do not delay urgent fixes to include other changes.
   Before opening a public pull request, prepare and test patches for
   affected supported releases in private. CI does not run in the private
   fork, so run its checks locally. Resolve any release blockers and
   confirm the advisory is ready.
   Do the rest on the same day:
   * Open one combined public pull request with all fixes for the
     [patch release branch](how-to-make-releases.md#patching-a-release),
     such as `release/v0.4.1`, so CI runs once. Open separate pull requests
     for `main` afterwards, one per fix. Do not use the merge button on the
     GitHub advisory page. It merges the private pull requests directly,
     without CI, and branch protection can block it.
   * Merge the patch release pull request once CI passes and publish the
     patch, then merge the `main` pull requests.
   * Verify that users can obtain the fixes.
   * Close the private pull requests without merging them and publish the
     GitHub advisory.

   If no patch is needed, publish any required advisory as soon as it is
   ready.
5. Notify the reporter.

If the vulnerability or its fix becomes public before a patched release is
available, notify users promptly and share available mitigations. Do the
same if the vulnerability is under active exploitation.
