# certforge

certforge is an ACME client for a server that runs systemd. It obtains TLS
certificates from a certificate authority such as Let's Encrypt (RFC 8555)
and renews them from a systemd timer, answers the challenges of the
authority itself, publishes the TLSA records of DANE, keeps keys and
secrets encrypted as systemd credentials if asked to, and reloads the
services that use the certificates. It is meant for people who run their
own servers, and often their own DNS.

- **Challenges**: DNS-01 through dynamic updates of the DNS signed with
  TSIG (RFC 2136), HTTP-01 from a server of its own or from the
  directory of a web server, and TLS-ALPN-01, with a solver chosen for each
  certificate.
- **Wildcards and IP addresses**: wildcard certificates through DNS-01, and
  certificates for IPv4 and IPv6 addresses through HTTP-01 or TLS-ALPN-01.
- **DANE**: TLSA records (RFC 6698, RFC 7671, RFC 7672) published after
  each issuance, for as many servers as share a certificate. DANE-EE
  records of the public key survive renewals, and the record of a rotated
  key can be published ahead of it.
- **systemd**: a timer that renews certificates daily, private keys, TSIG
  secrets and the ACME account as credentials encrypted with
  `systemd-creds`, and hooks that reload or restart units through D-Bus,
  or run commands.
- **One TOML file**, with named DNS clients, named solvers and named hooks
  that the certificates refer to.

The configuration also has a solver for each domain of a certificate, but
this has a [known problem](doc/troubleshooting.md#known-problems) in this
version.

## What it needs

- Linux on x86_64 or aarch64, with systemd and glibc 2.34 or later.
- An ACME certificate authority, such as Let's Encrypt.
- For DNS-01, a DNS server that takes dynamic updates signed with TSIG for
  the zones of the certificates. For HTTP-01, port 80 of the host, or a
  web server on it. For TLS-ALPN-01, port 443 of the host.
- For DANE, zones signed with DNSSEC.

## Installing

Each [release](https://github.com/rkivalin/certforge/releases) has packages
for Debian, Ubuntu and Arch Linux, and archives of the binary. On Debian
and Ubuntu, with the number of the [latest
release](https://github.com/rkivalin/certforge/releases/latest) in place
of `<version>`:

```sh
curl -fLO https://github.com/rkivalin/certforge/releases/download/v<version>/certforge_<version>-1_amd64.deb
sudo apt install ./certforge_<version>-1_amd64.deb
```

[Installing certforge](doc/install.md) has the other packages, checking a
download, and building from source.

## A minimal configuration

`/etc/certforge/config.toml`, for a certificate whose name is validated
through dynamic updates of its zone, with the secret of the TSIG key in
`/etc/certforge/tsig.key`:

```toml
[acme]
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
account_key_path = "/etc/certforge/account-staging.key"
contact = ["mailto:admin@example.com"]

[dns.main]
server = "ns1.example.com"
zone = "example.com"
tsig_key_path = "/etc/certforge/tsig.key"
tsig_key_name = "certforge."

[solver.dns]
type = "dns-01"
dns = "main"

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
solver = "dns"
key_path = "/etc/certforge/keys/mail.key"
cert_path = "/etc/certforge/certs/mail.pem"
```

It uses the staging environment of Let's Encrypt, whose certificates no
client trusts, to try the configuration out. Then:

```sh
sudo certforge config-check
sudo certforge issue --name mail
sudo certforge status
```

Once that works, remove `directory_url`, point `account_key_path` at a new
file for the production account, and run `sudo certforge issue --name mail`
again. Add a hook that reloads the services that use the certificate:

```toml
  [[certificate.hook]]
  type = "systemd-reload"
  unit = "postfix.service"
```

and turn on the timer:

```sh
sudo systemctl enable --now certforge.timer
```

## Documentation

The documentation is in [doc/](doc/README.md), and on
[kivalin.dev](https://kivalin.dev/certforge/docs/):

- [Installing certforge](doc/install.md)
- [Configuration](doc/configuration.md)
- [Challenges](doc/challenges.md)
- [DANE](doc/dane.md)
- [Running in production](doc/production.md)
- [Troubleshooting](doc/troubleshooting.md)
- [Upgrading](doc/upgrading.md)

## Building

certforge is written in Rust. A build and the checks that CI runs:

```sh
cargo build --release --locked
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

[AGENTS.md](AGENTS.md) describes the layout of the code, the tests, and
how to try certforge out against a local CA and DNS server.

## Security

Report a vulnerability in private, as [SECURITY.md](SECURITY.md) says. Only
the newest release gets fixes.

## License

MIT
