# Configuration

certforge reads its configuration from `/etc/certforge/config.toml`, or
from the file that `--config` names. The file is TOML.
[examples/config.toml](../examples/config.toml), which the packages install
there, shows the settings, most of those that are optional in comments.

- certforge reads the file each time it runs, so a change takes effect at
  the next run. Every command refuses a file with a value that a setting
  doesn't take, a key that certforge doesn't know, or a reference to a name
  that isn't defined, and says why. `certforge config-check` checks the file
  and does nothing else: run it after each change.
- Paths are used as they are written, so write them in full. A relative
  path would be taken from the directory that certforge runs in, `/` under
  systemd.
- A secret, such as a private key, is either a plain file, in a setting
  that ends in `_path`, or a file encrypted with `systemd-creds`, in one
  that ends in `_credential`. With both, certforge uses the credential
  ([Encrypted credentials](production.md#encrypted-credentials)).
- DNS clients, solvers and named hooks have names, by which certificates
  and DANE blocks refer to them.

A minimal configuration, for a certificate whose domain is validated
through dynamic updates of its zone:

```toml
[acme]
account_key_path = "/etc/certforge/account.key"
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

## The top level

### `default_solver`

The solver of each domain whose certificate names none, by its name in
[`[solver.<name>]`](#solvername), as in `"dns"`. Without it, every
certificate needs [`solver`](#certificatesolver) or
[`solvers`](#certificatesolvers).

A TOML file has the keys of its top level before its first table, so
`default_solver` goes above `[acme]`.

## `[acme]`

The certificate authority and the account at it. Required.

### `acme.directory_url`

The URL of the directory of the CA's ACME server. Default:
`"https://acme-v02.api.letsencrypt.org/directory"`, the production
environment of Let's Encrypt. Its staging environment, for trying a
configuration out, is
`"https://acme-staging-v02.api.letsencrypt.org/directory"` ([The staging
environment](troubleshooting.md#the-staging-environment)).

The URL counts only when an account is registered: certforge goes on using
the CA that the account file names. Another URL needs another account file
too ([The ACME account](install.md#the-acme-account)).

### `acme.account_key_credential`

A file encrypted with `systemd-creds` that holds the ACME account, as for
[`account_key_path`](#acmeaccount_key_path). certforge encrypts it when it
registers the account. One of the two is required.

### `acme.account_key_path`

A file that holds the ACME account, with its private key. certforge writes
it when it registers the account: with `certforge account create`, or at a
run that has a certificate to order and finds no file there. Keep a copy
([Backups](production.md#backups)).

### `acme.contact`

Required, with at least one entry. How the CA may reach the holder of the
account, as URLs: `["mailto:admin@example.com"]`. They are sent when the
account is registered, and a change later doesn't reach the CA.

## `[dns.<name>]`

A DNS client: a server that takes dynamic updates (RFC 2136) for some
zones, and the TSIG key that signs them. DNS-01 solvers publish the TXT
records of their challenges through one, and DANE blocks their TLSA
records. `<name>` is how they refer to it, as `main` in `[dns.main]`
([Dynamic updates and their keys](challenges.md#dynamic-updates-and-their-keys)).

### `dns.<name>.server`

Required. The server that takes the updates, the primary of the zones, as
a host name or an address: `"ns1.example.com"`, `"192.0.2.53"`.

### `dns.<name>.zone`

The zone that the server takes updates for, as in `"example.com"`. One of
`zone` and [`zones`](#dnsnamezones) is required.

### `dns.<name>.zones`

The zones that the server takes updates for, when there are several:
`["example.com", "example.org"]`. With `zone` too, the zones of both
count. A name goes to the zone that it ends in, the longest one when
several match, so with `["example.com", "sub.example.com"]` the TXT record
for `www.sub.example.com` goes to `sub.example.com`.

### `dns.<name>.tsig_key_credential`

A file encrypted with `systemd-creds` that holds the secret of the TSIG
key, as for [`tsig_key_path`](#dnsnametsig_key_path). One of the two is
required.

### `dns.<name>.tsig_key_path`

A file that holds the secret of the TSIG key, in base64, as the line
`secret` of a key that `tsig-keygen` writes has it, without the quotes,
and nothing else.

### `dns.<name>.tsig_key_name`

Required. The name of the TSIG key, as the server knows it:
`"certforge."`.

### `dns.<name>.tsig_algorithm`

The algorithm of the TSIG key: `"hmac-sha256"`, `"hmac-sha384"` or
`"hmac-sha512"`, as the server has it. Default: `"hmac-sha256"`.

### `dns.<name>.port`

The port of the server. Default: `53`.

### `dns.<name>.protocol`

`"tcp"` or `"udp"`. Default: `"tcp"`. certforge uses TCP either way, and
logs a warning for `"udp"`.

## `[solver.<name>]`

A challenge solver: how the challenges of a domain are answered
([Challenges](challenges.md)). `<name>` is how certificates and
[`default_solver`](#default_solver) refer to it, as `dns` in
`[solver.dns]`. The other settings depend on its type.

### `solver.<name>.type`

Required. The challenge that the solver answers: `"dns-01"`, `"http-01"`
or `"tls-alpn-01"`.

With `type = "dns-01"`:

### `solver.<name>.dns`

Required. The DNS client that publishes the TXT records of the challenges,
by its name in [`[dns.<name>]`](#dnsname): `"main"`.

### `solver.<name>.propagation_delay`

How many seconds certforge waits, once it has published the TXT records of
a certificate, before it has the CA check them, so that the other servers
of the zone have them by then. Default: `5`. When the domains of a
certificate use several solvers, the longest delay counts.

With `type = "http-01"` or `type = "tls-alpn-01"`:

### `solver.<name>.listen`

The address and the port that certforge serves the challenges on while it
runs, as `"[::]:80"`, or a list of them, as `["[::]:80", "[::]:8080"]`.
An address needs its port. certforge serves on each address that it can
bind, and logs a warning for the others. When it can bind none, the
renewal fails.

- With `http-01`, it serves HTTP, and the CA connects to port 80. One of
  `listen` and [`webroot`](#solvernamewebroot) is required, and not both.
- With `tls-alpn-01`, it serves TLS, and the CA connects to port 443.
  `listen` is required.

With `type = "http-01"`, instead of `listen`:

### `solver.<name>.webroot`

A directory that a web server serves at port 80 of the domains of the
solver, as `"/var/www/acme"`. certforge writes a file for each challenge
into `.well-known/acme-challenge/` under it, creating the directories that
are missing, and deletes the file once the order is done
([HTTP-01](challenges.md#http-01)).

## `[[hook]]`

A named hook: an action that certificates name in their
[`hooks`](#certificatehooks). It runs once, after the certificates of a
run have been renewed, if at least one of those that name it was. Named
hooks run in the order of the file ([Hooks](production.md#hooks)).

### `hook.name`

Required. The name that certificates give in `hooks`, as
`"reload-postfix"`.

### `hook.type`

Required. What the hook does: `"systemd-reload"`, `"systemd-restart"` or
`"command"`.

With `type = "systemd-reload"` or `type = "systemd-restart"`:

### `hook.unit`

Required. The systemd unit to reload or to restart, as `"nginx.service"`.
certforge asks systemd through D-Bus, and leaves a unit that isn't active
alone, so that it doesn't start a service that was stopped.

With `type = "command"`:

### `hook.command`

Required, and not empty. The program and its arguments, as a list:
`["/usr/local/bin/deploy-cert", "--name", "mail"]`. It runs without a
shell, as root, with the environment of certforge, which waits for it to
exit. An exit status other than 0 is logged, with what the program wrote
to its standard error.

## `[[certificate]]`

A certificate: its names, its key, the challenges that its names are
validated with, and where its files go. A configuration has a
`[[certificate]]` for each.

### `certificate.name`

Required, and not empty. The name of the certificate in the log and in
commands, as in `certforge issue --name mail`. Each certificate has its own.

### `certificate.domains`

Required, and not empty. The names and the IP addresses that the
certificate is for, as in `["example.com", "www.example.com"]`. A
wildcard, `"*.example.com"`, needs DNS-01, and an address, such as
`"203.0.113.1"` or `"2001:db8::1"`, needs HTTP-01 or TLS-ALPN-01
([Challenges](challenges.md)).

When the names differ from those of the certificate, the next run renews it.

### `certificate.key_type`

The type of the key: `"ecdsa-p256"`, `"ecdsa-p384"`, `"rsa-2048"` or
`"rsa-4096"`. Default: `"ecdsa-p256"`.

Most deployments want ECDSA, whose keys and signatures are smaller and cost
a server less. RSA is for clients that take nothing else.

When the type changes, the next renewal makes a new key of the new type.
With DANE, read [Renewals](dane.md#renewals) first.

### `certificate.key_credential`

A file encrypted with `systemd-creds` that holds the private key, as for
[`key_path`](#certificatekey_path). One of the two is required. A service
loads it with `LoadCredentialEncrypted=` ([Encrypted
credentials](production.md#encrypted-credentials)), and `key_mode`,
`key_owner` and `key_group` don't apply to it.

### `certificate.key_path`

A file that holds the private key, as PEM, in PKCS #8. certforge makes the
key when it first issues the certificate and writes it there, creating
the directory if it is missing, and keeps it at renewals unless
[`rotate_key`](#certificaterotate_key) is on. A key put there beforehand is
used if it is a PKCS #8 key of `key_type`, in PEM or DER. A file that holds
no key that certforge can use fails the renewal, and stays as it is
([An account or a key that doesn't
load](troubleshooting.md#an-account-or-a-key-that-doesnt-load)).

### `certificate.key_mode`

The mode of the file of `key_path`, in octal: `"0640"`. Default: `"0600"`.
certforge sets it again at each run ([Files and
permissions](production.md#files-and-permissions)).

### `certificate.key_owner`

The user that owns the file of `key_path`, by name: `"root"`. Without it,
the owner stays as it is. `config-check` doesn't look the name up, and a
user that the system doesn't have fails the renewal.

### `certificate.key_group`

The group of the file of `key_path`, by name: `"postfix"`. Without it, the
group stays as it is. A group that the system doesn't have fails as a user
does.

### `certificate.cert_path`

Required. The file that the certificate goes to, as PEM: the certificate,
then the certificates of the CA that it chains to, which is what a service
takes as its full chain. certforge creates the directory if it is missing.
It reads the file to learn when the certificate expires, and renews a
certificate whose file is missing or can't be read.

### `certificate.cert_mode`

The mode of the file of `cert_path`, in octal: `"0644"`. Default:
`"0644"`.

### `certificate.cert_owner`

The user that owns the file of `cert_path`, by name. Without it, the owner
stays as it is.

### `certificate.cert_group`

The group of the file of `cert_path`, by name. Without it, the group stays
as it is.

### `certificate.profile`

The profile of the CA that the certificate is ordered with, as in
`"shortlived"`. Without it, the CA's default. A profile that the CA doesn't
have fails the order. Let's Encrypt issues certificates for IP addresses
only in its `shortlived` profile, whose certificates last about six days
([Profiles](https://letsencrypt.org/docs/profiles/)).

### `certificate.renew_before_days`

How many days before it expires the certificate is renewed. Default:
`30`. A certificate that lasts less than 90 days needs a lower number, about
a third of its life ([The
timer](production.md#the-timer-and-when-a-certificate-is-renewed)).

### `certificate.rotate_key`

Whether each renewal makes a new key. Default: `false`, which keeps the
key once it is made, and with it the TLSA records that depend on the key
alone. With DANE, turn on [`pre_publish`](#certificatedanepre_publish) with
it ([Key rotation](dane.md#key-rotation)).

### `certificate.solver`

The solver of every domain of the certificate, by its name in
[`[solver.<name>]`](#solvername), as in `"dns"`. Without it or `solvers`,
the domains use [`default_solver`](#default_solver). A certificate can't
have both `solver` and `solvers`.

### `certificate.solvers`

A solver for each domain, in the order of `domains`, for a certificate
whose domains are validated in different ways: `["dns", "http"]`
([Choosing a solver for each
domain](challenges.md#choosing-a-solver-for-each-domain)).

### `certificate.hooks`

The named hooks that a renewal of the certificate triggers, by their names
in [`[[hook]]`](#hook): `["reload-postfix"]`.

## `[[certificate.dane]]`

A DANE block of the certificate: a TLSA record that certforge publishes at
names of the DNS through a DNS client, each time it issues the
certificate ([DANE](dane.md)). A certificate can have several, as for names
in zones of different DNS clients.

### `certificate.dane.dns`

Required. The DNS client that publishes the records, by its name in
[`[dns.<name>]`](#dnsname): `"main"`.

### `certificate.dane.usage`

The certificate usage of the record: `"ee"` (DANE-EE, 3) or `"pkix-ee"`
(PKIX-EE, 1). Default: `"ee"`. certforge computes the record from the
certificate that it issued, so `config-check` refuses `"ta"` (DANE-TA, 2)
and `"pkix-ta"` (PKIX-TA, 0), which name the certificate of an authority.

### `certificate.dane.selector`

What the record matches: `"spki"` (1), the public key, or `"full"` (0),
the whole certificate. Default: `"spki"`.

### `certificate.dane.matching`

How the record holds what it matches: `"sha256"` (1) or `"sha512"` (2), as
a hash, or `"full"` (0), as it is. Default: `"sha256"`.

### `certificate.dane.names`

Required, and not empty. The names of the TLSA records: `_`, the port,
`._tcp.` and the name that clients reach the service at, as in
`["_25._tcp.mail.example.com"]`. Each name gets the same record. certforge
replaces every TLSA record at these names, so each name belongs to one
block of one certificate.

### `certificate.dane.ttl`

The TTL of the records, in seconds. Default: `300`. With `pre_publish`,
it is also how long certforge waits between publishing the record of a new
key and using the key.

### `certificate.dane.pre_publish`

Whether the record of a new key is published next to the old one, a TTL
ahead of the renewal that brings the key in. Default: `false`. It applies
only with [`rotate_key`](#certificaterotate_key) ([Key
rotation](dane.md#key-rotation)). `config-check` refuses it with `selector =
"full"`, as the record of a certificate can't be published before the
certificate is issued.

## `[[certificate.hook]]`

An inline hook of the certificate: it runs right after each renewal of the
certificate, once its TLSA records are published. A certificate can have
several, which run in the order of the file ([Hooks](production.md#hooks)).

### `certificate.hook.type`

Required. What the hook does: `"systemd-reload"`, `"systemd-restart"` or
`"command"`, as for a [named hook](#hooktype).

With `type = "systemd-reload"` or `type = "systemd-restart"`:

### `certificate.hook.unit`

Required. The systemd unit to reload or to restart, as for a [named
hook](#hookunit).

With `type = "command"`:

### `certificate.hook.command`

Required, and not empty. The program and its arguments, as for a [named
hook](#hookcommand).

## The command line

```
certforge [--config FILE] [--state-dir DIR] [--dry-run] [--verbose] COMMAND
```

The options come before the command, as in `certforge --dry-run renew`.

- `--config FILE`, `-c FILE`: the configuration file. Default:
  `/etc/certforge/config.toml`.
- `--state-dir DIR`: the directory of the state that certforge keeps
  between runs, such as a key rotation that waits for its TLSA records
  ([Key rotation](dane.md#key-rotation)). Default: `/var/lib/certforge`.
- `--dry-run`, `-n`: the command says what it would do, and does none of it
  ([A dry run](#a-dry-run)).
- `--verbose`, `-v`: more detail in [the log](#the-log). `-v` adds the debug
  messages of certforge, `-vv` its trace messages, and `-vvv` those of the
  libraries that it uses.
- `--help` and `--version`.

The commands:

- `renew [--name NAME] [--force]`: renews each certificate that has none
  yet, whose time has come, whose `domains` changed or whose key doesn't
  match, then runs the hooks that the renewals triggered. `--name` takes one
  certificate only, and `--force` renews it whether or not its time has come.
  The timer runs `renew`.
- `issue --name NAME`: renews a certificate now, as
  `renew --name NAME --force` does.
- `status [--name NAME]`: shows each certificate and when it expires, and
  says `OK`, `NEEDS RENEWAL` or `NOT ISSUED`. It reads the files and asks no
  server.
- `dane-publish [--name NAME]`: publishes the TLSA records of the
  certificates as their files have them ([DANE](dane.md)).
- `dane-check [--name NAME]`: compares the TLSA records that the DNS
  server has with those of the certificates, and exits with the status 1
  when one is missing or differs, or its certificate has no file ([Checking
  the records](dane.md#checking-the-records)).
- `config-check`: checks the configuration.
- `account create`: registers a new account at the CA and writes it to the
  account file, in place of one that may be there.
- `account show`: prints the URL that the CA knows the account by.
- `account deactivate`: deactivates the account at the CA, for good, and
  deletes its file.

certforge exits with the status 0 when all went well, which includes a
certificate that isn't due, with 1 when something failed ([When a renewal
fails](production.md#when-a-renewal-fails)), and with 2 for a command line
that it doesn't understand.

### The log

A command prints its result to the standard output, such as the
certificates of `status` and the records of a dry `dane-publish`. The log
goes to the standard error, and so does the `Error: …` that a failed command
ends with:

```sh
sudo certforge --dry-run dane-publish >records.zone
sudo certforge --dry-run renew 2>renew.log
```

### A dry run

```sh
sudo certforge --dry-run renew
sudo certforge --dry-run account deactivate
```

With `--dry-run`, `renew`, `issue`, `account create` and `account
deactivate` log what they would do, as `dry-run: would issue certificate`,
and `dane-publish` prints the TLSA records. They read the files, change
nothing, and ask neither the CA nor a DNS server. So a dry run fails when an
account or a key that it needs [doesn't
load](troubleshooting.md#an-account-or-a-key-that-doesnt-load), but doesn't
find a challenge that would fail or a DNS server that would refuse an update.

## The environment

- `RUST_LOG`: which messages are logged, in place of the levels that
  `--verbose` gives: a level, such as `debug`, or a level for each module,
  as in `certforge=debug,instant_acme=debug`.
- `NO_COLOR`: set to anything but an empty string, turns off the colors
  that the log has on a terminal.
- `JOURNAL_STREAM`: set by systemd, and not by hand. It has the log written
  in the form of the journal.
- `SSL_CERT_FILE` and `SSL_CERT_DIR`: a file of certificates, in PEM, and
  directories of them, separated by colons. certforge trusts these
  authorities for the HTTPS of the CA's ACME server, in place of those of
  the system.
- `DBUS_SYSTEM_BUS_ADDRESS`: the address of the system bus, when it isn't
  `unix:path=/var/run/dbus/system_bus_socket`.
- `PATH`: where certforge finds `systemd-creds`, and the program of a
  `command` hook that isn't given by its full path.

## The systemd units

The service, `certforge.service`, runs `/usr/bin/certforge renew` as root,
which binding port 80, setting the owners of files, encrypting credentials
with the key of the host and reloading other units take. `ProtectHome=`
hides `/home`, `/root` and `/run/user` from it, so the files of the
configuration can't be there.

The timer, `certforge.timer`, starts the service once a day ([The
timer](production.md#the-timer-and-when-a-certificate-is-renewed)).

A drop-in changes them: `sudo systemctl edit certforge.timer` opens one for
the timer, here to run twice a day:

```ini
[Timer]
OnCalendar=
OnCalendar=*-*-* 02,14:30:00
```

and `sudo systemctl edit certforge.service` one for the service, here to
log the debug messages too:

```ini
[Service]
Environment=RUST_LOG=certforge=debug
```
