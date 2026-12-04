# Security policy

h1ctl stands between AI agents and a HackerOne account, so a bug in it can expose unpublished vulnerability reports or submit reports without consent. Report security problems privately.

## Report a vulnerability

Report it through a GitHub Security Advisory at <https://github.com/Aero123421/h1ctl/security/advisories/new>.

Do not open a public issue, pull request, or discussion about a vulnerability. Do not include real HackerOne tokens, report content, or other people's data in your report.

Include the following:

- The h1ctl version (`h1ctl version --json`), your OS, and your architecture.
- The affected component, such as the permission engine, the sanitizer, config signing, the audit log, the approval prompt, or the API client.
- Steps to reproduce. A failing test or a captured API response is the most useful form.
- The impact: what an attacker gains, and what the attacker must already control.
- Any fix or mitigation that you suggest.

## What to expect

These are targets for a volunteer project, not guarantees:

| Step | Target |
|---|---|
| Acknowledge your report | 3 business days |
| First assessment and severity | 10 business days |
| Fix for a critical or high severity issue | 30 days |
| Fix for a medium or low severity issue | The next minor release |

We coordinate the disclosure date with you and credit you in the advisory unless you ask us not to. We request a CVE for every confirmed vulnerability in a released version.

## Supported versions

Only the latest minor release line gets security fixes. For example, when 1.4.x is the latest line, fixes ship as a new 1.4 patch release, and 1.3.x gets no fixes. Upgrade to the latest release before you report a problem.

## Scope

These problems are in scope:

- A way to run a tool that the configured policy denies, or to run a tool configured as `ask` without approval, without running your own code as the victim's user.
- Text in an API response that escapes the sanitizer. Examples are an active terminal escape sequence, hidden Unicode that is not shown as `\u{XXXX}`, or output that spoofs the approval prompt.
- A way to make h1ctl accept a modified, deleted, or rolled-back config without reporting `tampered`.
- An API token or report content that reaches stdout, stderr, the audit log, or a file other than the keychain.
- An `intents.attach` path that escapes `constraints.allowed_attach_dirs`.
- A request that reaches a host other than `api.hackerone.com`, or a redirect or ambient proxy that h1ctl follows.
- An audit chain that `h1ctl audit verify` accepts after an entry in the middle of the log was changed or removed.
- Problems in the release pipeline, such as unsigned artifacts or a workflow that untrusted input can control.

These problems are out of scope:

- Attacks that need code execution as the victim's user. The [threat model](README.md#threat-model) lists these limits, for example reading the keychain or answering the prompt from a pseudo-terminal.
- Vulnerabilities in HackerOne itself. Report those to HackerOne's own program at <https://hackerone.com/security>.
- An agent that follows visible instructions in sanitized text. h1ctl labels that text as untrusted but cannot control the model.
- Denial of service against your own machine, such as a very large `--max-items` value.

## Threat model

The [Threat model](README.md#threat-model) section of the README describes what h1ctl protects against and what it cannot protect against. Read it before you report, because it lists the known limits.
