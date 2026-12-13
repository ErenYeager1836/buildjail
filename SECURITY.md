# Security policy

buildjail is a security boundary, so a bypass is a security bug.

## Reporting

Please report bypasses privately through
[GitHub security advisories](https://github.com/ErenYeager1836/buildjail/security/advisories/new),
not in public issues. Include the kernel version (`uname -r`), the output of
`buildjail doctor --json`, and the smallest program that escapes.

You can expect an acknowledgement within 7 days. Fixed bypasses get an escape test
named after the matching row of [the threat model](docs/THREAT_MODEL.md).

## Scope

In scope: anything a jailed build step can do that [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
says it cannot. Out of scope: rows the threat model lists as residual risk, kernel
vulnerabilities, and behaviour under `--allow-weaker`, `--allow-network` or
`--allow-unix-connect`.
