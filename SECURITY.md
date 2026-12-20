# Security

## Reporting a vulnerability

Report a vulnerability in private, and not in an issue, a pull request or
a discussion, which everyone can read. On GitHub, under the Security tab
of the repository, "Report a vulnerability" opens a form that only you and
the maintainer see:
<https://github.com/rkivalin/certforge/security/advisories/new>.

A report helps most when it says:

- the version of certforge, as `certforge --version` prints it, and
  whether it runs from a package or the binary;
- what an attacker can do, and what they need first, such as an account
  on the host, a place on the network, or control of a CA or a DNS server;
- how to reproduce it: the configuration, the commands and what they
  print, as small as they can be.

Leave out secrets, such as keys and TSIG secrets, and the names and
addresses of your own deployment, unless they are part of the problem.

## What counts as a vulnerability

certforge runs as root, holds the private keys of the certificates, the
key of the ACME account and the TSIG secrets, writes the certificates and
keys that services trust, and changes DNS records. A vulnerability is a
way for someone who doesn't control the host or its configuration to:

- read a private key, the key of the account or a TSIG secret: from a
  file, even for a moment, from a log, or from the arguments of a process;
- make certforge write a certificate or a key other than the one it
  obtained or made, or write outside the paths of its configuration and
  its state directory;
- make it publish or delete DNS records other than its challenges and the
  TLSA records of its certificates, or TLSA records that don't match the
  certificate that it wrote;
- run a command or act on a unit that the configuration doesn't name.

What needs root or a change to the configuration already isn't one: a
`command` hook runs any program as root by design. A failed renewal is a
bug, unless someone else can cause it on purpose. The defects that
[Known problems](doc/troubleshooting.md#known-problems) lists are known,
but a way to exploit one is worth a report.

## Supported versions

Only the newest release is supported. A fix comes in a new release, and
not as a change to an older one: [Upgrading](doc/upgrading.md) says what
an upgrade needs.
