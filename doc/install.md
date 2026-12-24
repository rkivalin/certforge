# Installing certforge

This guide installs certforge on a Linux host with systemd, issues a first
certificate from the staging environment of Let's Encrypt and then from
its production one, and turns on the timer that renews it. [Running in
production](production.md) covers what certificates that services depend
on need on top of that.

## What certforge needs

- **Linux on x86_64 or aarch64, with systemd.** The packages and the binary
  need glibc 2.34 or later, which Debian 12, Ubuntu 22.04 and their
  successors have. certforge runs from a systemd timer and reloads
  services through systemd. Encrypted credentials need `systemd-creds`,
  which systemd has from version 250 on.
- **A certificate authority that speaks ACME** (RFC 8555), such as Let's
  Encrypt, reached over HTTPS. certforge checks its certificate against
  the authorities that the system trusts, which the package
  `ca-certificates` brings on Debian and Ubuntu.
- **A way to answer the challenges of the CA** for each name of a
  certificate ([Challenges](challenges.md)):
  - for DNS-01, which wildcards need, the primary DNS server of the zone,
    taking dynamic updates (RFC 2136) signed with a TSIG key over TCP;
  - for HTTP-01, port 80 of the host, either free while certforge runs or
    served by a web server from a directory that certforge writes to;
  - for TLS-ALPN-01, port 443 of the host, free while certforge runs.
    Addresses need this one or HTTP-01.
- **A zone signed with DNSSEC**, for DANE only ([DANE](dane.md)).

certforge isn't a daemon: the timer starts it once a day, and it exits
when it is done.

## Getting certforge

Each [release](https://github.com/rkivalin/certforge/releases) has packages
for Debian, Ubuntu and Arch Linux, archives of the binary, and a
`SHA256SUMS` file signed by the maintainer.

<!-- github -->
Below, put the number of the
[latest release](https://github.com/rkivalin/certforge/releases/latest) in
place of `<version>`.
<!-- /github -->

### Debian and Ubuntu

```sh
curl -fLO https://github.com/rkivalin/certforge/releases/download/v<version>/certforge_<version>-1_amd64.deb
sudo apt install ./certforge_<version>-1_amd64.deb
```

On aarch64, the package is `certforge_<version>-1_arm64.deb`. It installs:

- the binary, `/usr/bin/certforge`;
- the systemd units, `certforge.service` and `certforge.timer`;
- an example configuration, `/etc/certforge/config.toml`, which an upgrade
  doesn't overwrite once it is edited;
- the directory `/etc/certforge/certs`, which only root may write to, and
  the state directory, `/var/lib/certforge`, which only root may enter.

The timer stays disabled until it is enabled, since the configuration has
to be filled in first.

### Arch Linux

```sh
curl -fLO https://github.com/rkivalin/certforge/releases/download/v<version>/certforge-<version>-1-x86_64.pkg.tar.zst
sudo pacman -U certforge-<version>-1-x86_64.pkg.tar.zst
```

On aarch64, the package is `certforge-<version>-1-aarch64.pkg.tar.zst`. It
installs the same files as the `.deb`, and leaves the timer disabled too.

### The binary

`certforge-<version>-x86_64-linux.tar.gz` and
`certforge-<version>-aarch64-linux.tar.gz` hold a folder of their own name,
with the binary, the units, the example configuration and the license. The
service runs `/usr/bin/certforge`:

```sh
curl -fLO https://github.com/rkivalin/certforge/releases/download/v<version>/certforge-<version>-x86_64-linux.tar.gz
tar -xzf certforge-<version>-x86_64-linux.tar.gz
cd certforge-<version>-x86_64-linux
sudo install -m 0755 certforge /usr/bin/certforge
sudo install -m 0644 certforge.service certforge.timer /etc/systemd/system/
sudo install -d /etc/certforge
sudo install -m 0644 config.toml /etc/certforge/config.toml
sudo install -d -m 0750 /etc/certforge/certs
sudo install -d -m 0700 /var/lib/certforge
sudo systemctl daemon-reload
```

### Checking a download

`SHA256SUMS` lists the checksums of every file of a release, and
`SHA256SUMS.asc` is its signature by the key that GitHub has for the
maintainer:

```sh
curl -fLO https://github.com/rkivalin/certforge/releases/download/v<version>/SHA256SUMS
curl -fLO https://github.com/rkivalin/certforge/releases/download/v<version>/SHA256SUMS.asc
curl -fsSL https://github.com/rkivalin.gpg | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The tags of the releases are signed with the same key.

### From source

A build needs Rust and a C compiler, such as gcc. It compiles its own
AWS-LC, the cryptography that certforge uses, also on a system that has it as
a library: `AWS_LC_SYS_USE_SYSTEM=1` in the environment of the build links
that library instead.

```sh
git clone https://github.com/rkivalin/certforge
cd certforge
cargo build --release --locked
```

The binary is `target/release/certforge`, and `examples/` has the units
and the configuration, to install as above.
`cargo install --path . --root /usr/local` builds and installs the binary
as `/usr/local/bin/certforge` instead, and the service then needs its
`ExecStart=` changed in a drop-in ([The systemd
units](configuration.md#the-systemd-units)). A build from source reports
the version of `Cargo.toml`, unless `CERTFORGE_VERSION` in the environment
of the build names another. `certforge --version` prints it.

## Configuring certforge

The configuration is `/etc/certforge/config.toml`. The example that comes
with certforge shows the settings in comments, and
[Configuration](configuration.md) explains each of them. This guide sets up
one certificate, for `mail.example.com`, whose name is validated with
DNS-01 through dynamic updates of the zone `example.com`.

The DNS server needs a TSIG key that may update the TXT record
`_acme-challenge.mail.example.com`. With BIND, `tsig-keygen` makes one, and
[Dynamic updates and their
keys](challenges.md#dynamic-updates-and-their-keys) shows how the zone lets
it update the record. certforge needs the secret of the key, the value of
`secret` without its quotes, in a file that only root can read. As root:

```sh
cd /etc/certforge
umask 077
${EDITOR:-vi} tsig.key
install -d -m 0700 keys
```

The directory `keys` will hold the private keys of the certificates. Then,
in `config.toml`, with the CA's staging environment for now:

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

`sudo certforge config-check` checks it:

```
Configuration is valid. 1 certificate(s) configured.
  - mail: 1 domain(s), 0 DANE block(s), 0 hook(s) (0 named, 0 inline)
```

## The ACME account

certforge acts at the CA through an account. `sudo certforge account
create` registers one with the addresses of `contact`, and writes it to the
file of `account_key_path`. Without that, the first run that needs the
account registers it. Registering agrees to the terms of service of the CA:
Let's Encrypt has its subscriber agreement in its
[repository](https://letsencrypt.org/repository/).

The file holds the key of the account and the URL of the directory that it
was registered at, so an account stays at its CA: changing `directory_url`
doesn't move it. That is why the staging environment has an account file
of its own here, and the production one will have another.
`sudo certforge account show` prints the URL of the account. `account create`
replaces the account of a file that is there, and `account deactivate` can't
be undone: with `--dry-run` before the command, as in `sudo certforge
--dry-run account deactivate`, they say what they would do and do none of it
([A dry run](configuration.md#a-dry-run)).

## The first certificate

Issue the certificate from the staging environment first. Its
certificates aren't trusted, but its limits on how many certificates and
failed validations an account may have are much higher than those of
production, and a mistake in the configuration costs nothing there:

```sh
sudo certforge issue --name mail
sudo certforge status
```

`issue` makes the key, orders the certificate, publishes the TXT record,
waits for the other servers of the zone to have it, has the CA check it,
removes it, and writes the certificate and the key, which it logs.
`status` then shows the certificate:

```
Certificate: mail
  Domains: mail.example.com
  Key type: ecdsa-p256
  Rotate key: false
  Cert path: /etc/certforge/certs/mail.pem
  Expires: 2027-03-20 01:00 UTC (90 days)
  Status: OK
  SANs: mail.example.com
```

[Troubleshooting](troubleshooting.md) has the errors that `issue` may log
instead.

Once that works, move to production: remove `directory_url`, whose default
is the production directory of Let's Encrypt, point `account_key_path` at
`/etc/certforge/account.key`, and issue the certificate again:

```sh
sudo certforge issue --name mail
```

That replaces the staging certificate, and keeps the key. Now the services
can use the certificate, and a hook tells them when it changes
([Hooks](production.md#hooks)):

```toml
  [[certificate.hook]]
  type = "systemd-reload"
  unit = "postfix.service"
```

## Turning on the timer

```sh
sudo systemctl enable --now certforge.timer
systemctl list-timers certforge.timer
```

The timer starts `certforge renew` every day, which renews each certificate
once it is within 30 days of its expiry
([`renew_before_days`](configuration.md#certificaterenew_before_days)).
`journalctl -u certforge` shows what each run did.

## Next

- [Challenges](challenges.md): HTTP-01, wildcards, certificates for IP
  addresses, and keeping dynamic updates away from the main zone.
- [DANE](dane.md): publishing the TLSA records of the certificate.
- [Running in production](production.md): permissions, encrypted
  credentials, hooks and noticing a failed renewal.
