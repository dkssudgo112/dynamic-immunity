# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability in Dynamic Immunity.

Use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability). Include what you found, how to reproduce it, and which version you used (`immunity --version`).

You should hear back within seven days. This is a pre-release project maintained in spare time, so fixes may take longer than that; we will tell you what to expect.

## What counts

- A way to make the engine allow something its rules say it should refuse (a bypass in normalization, matching or stage handling).
- A way for a guarded agent to change the guard's state, release itself or approve its own request.
- A way for client-written text to make the AI defender act outside its tool set, or to loosen a defense.
- A way to resolve an approval without being on the approver list, or to change what was approved after approval.
- Leakage of stored data, bot tokens or decoy credentials.
- Denial of service against the guard itself (for example a rule or input that makes evaluation hang).

## What does not

- A request that no rule matches and that therefore passes. That is the documented limit of a rule engine; propose a rule instead.
- Findings that require write access to the `.immunity/` directory or the operator's shell.
- The sample application in the demo. It is weak on purpose.

## Supported versions

Only the latest release.
