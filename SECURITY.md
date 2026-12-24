# Security policy

Kai is a security tool, so a bug in Kai can be an attack path. Please report
vulnerabilities privately.

## Reporting

- **Do not** open a public GitHub issue for a vulnerability.
- Use GitHub's private form: https://github.com/sameehj/kai/security/advisories/new
- Include steps to reproduce, affected version/commit, and impact.

We aim to acknowledge within 3 business days and to ship a fix or mitigation for
confirmed high-severity issues promptly, coordinating disclosure with you.

## Scope

In scope: the `kai` binary, `libkai`, the hook handlers, the installer, and the
audit log. Especially valued:

- A way to get a secret value written into the audit log.
- A policy that parses but fails **open** (allows an action it should block).
- A path or command that bypasses a `protect` rule (traversal, symlink,
  encoding, quoting tricks).
- A prompt-injection string that defeats the detectors (we expect gaps here —
  reports help us measure and close them).
- Memory-safety bugs in the core (crashes, overflows).

## What Kai does not claim

See the limits in [docs/ESCAPES.md](docs/ESCAPES.md) and [docs/COVERAGE.md](docs/COVERAGE.md). These are
documented limits, not vulnerabilities, but a bypass that defeats a documented
protection *is* in scope.

## Safe harbor

We will not pursue legal action for good-faith security research that respects
users' privacy, avoids data destruction, and gives us reasonable time to fix
issues before public disclosure.
