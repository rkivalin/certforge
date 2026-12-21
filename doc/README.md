# certforge documentation

certforge is an ACME client for a server that runs systemd. It obtains TLS
certificates from a certificate authority such as Let's Encrypt and renews
them from a systemd timer. It answers the challenges of the authority
itself, through dynamic updates of the DNS or over HTTP. It publishes the TLSA records of DANE for the certificates it renews, keeps
keys and secrets encrypted as systemd credentials if asked to, and reloads
the services that use the certificates.

- [Installing certforge](install.md): what it needs, getting it, the
  configuration, the ACME account, the first certificate and the timer.
- [Configuration](configuration.md): every setting, the command line, the
  environment and the systemd units.
- [Challenges](challenges.md): DNS-01, HTTP-01 and TLS-ALPN-01, dynamic
  updates and their keys, wildcards, a delegated challenge name,
  certificates for IP addresses and a solver for each domain.
- [DANE](dane.md): the TLSA records, when they are published, renewals and
  key rotation, checking them, and what DNSSEC has to provide.
- [Running in production](production.md): the timer and when a certificate
  is renewed, the files and their permissions, encrypted credentials,
  hooks, failed renewals and backups.
- [Troubleshooting](troubleshooting.md): the errors and what to do about
  them, rate limits, the staging environment and the known problems.
- [Upgrading](upgrading.md): versions, and what each upgrade asks.
