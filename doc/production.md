# Running in production

[Installing certforge](install.md) gets a first certificate issued and the
timer running. This page covers what certificates that services depend on
need on top of that.

## The timer and when a certificate is renewed

The timer, `certforge.timer`, starts `certforge renew` every day at 02:30
local time, delayed by up to 30 minutes at random so that hosts don't all
reach the CA at once. A machine that was off at the time runs it when it
starts. Each run:

1. sets the mode, the owner and the group of the key and certificate files
   that exist ([Files and permissions](#files-and-permissions));
2. renews each certificate that has no file yet, that expires within
   [`renew_before_days`](configuration.md#certificaterenew_before_days), 30
   days by default, or whose names aren't those of its
   [`domains`](configuration.md#certificatedomains), one after the other,
   each with its TLSA records and its inline hooks, and loads the ACME
   account for the first of them, or registers one if its file doesn't
   exist;
3. runs the named hooks that the renewals triggered.

A run that finds nothing to renew asks the CA nothing, and logs `no
certificate is due`. `sudo certforge --dry-run renew` says what the next run
would do, and does none of it
([A dry run](configuration.md#a-dry-run)).

A certificate that wasn't renewed is tried again at the next run, the next
day. With a certificate of 90 days and the default of 30, a certificate is
renewed when it is 60 days old, and a renewal that keeps failing has 30
days of runs before the certificate expires. A shorter certificate needs a
shorter window, about a third of its life, and perhaps a timer that runs
more often ([The systemd units](configuration.md#the-systemd-units)).

After a change of `domains`, the next run renews the certificate, and logs
`domains changed, renewing` with the names that were added and removed.
Until then, `sudo certforge status` says the same:

```
  Status: NEEDS RENEWAL (domains changed: added imap.example.com)
```

A change of another setting, such as `key_type` or `profile`, waits for the
next renewal. `sudo certforge issue --name mail` renews a certificate at
once.

## The user it runs as

The service runs certforge as root, with the hardening that [The systemd
units](configuration.md#the-systemd-units) lists. Root binds port 80 for
HTTP-01, sets the owners of the files, encrypts credentials with the key
of the host and asks systemd to reload other units. Every path of the
configuration is written by root, so a directory that holds keys should be
one that only root can enter, such as `/etc/certforge/keys` with the mode
`0700`.

`ProtectHome=` hides `/home`, `/root` and `/run/user` from the service, so
no path of the configuration can be there.

## Files and permissions

| File                                                        | Mode          | Written                               |
| ----------------------------------------------------------- | ------------- | ------------------------------------- |
| [`key_path`](configuration.md#certificatekey_path)          | `0600`        | when a key is made                    |
| [`cert_path`](configuration.md#certificatecert_path)        | `0644`        | at each renewal                       |
| [`account_key_path`](configuration.md#acmeaccount_key_path) | `0600`        | when the account is registered        |
| `/var/lib/certforge/state.json`                             | `0600`        | at a renewal or a key rotation        |
| `/var/lib/certforge/pending/<name>.key`                     | `0600`        | when a key rotation starts            |
| [Encrypted credentials](#encrypted-credentials)             | `0600`        | as the plain file in their place is   |

The modes of the key and of the certificate are defaults, which
[`key_mode`](configuration.md#certificatekey_mode) and
[`cert_mode`](configuration.md#certificatecert_mode) change, and
`key_owner`, `key_group`, `cert_owner` and `cert_group` set their owners.
certforge sets them each time `renew` or `issue` runs, on the files that
exist, before it looks at renewals, and again when it writes the files. A
change made to them by other means lasts until the next run. An owner or a
group that isn't set stays as it is when a file is replaced.

A service that reads its key as a user of its own needs the key readable
by its group, and the directories on the way to it open to that user:
certforge sets the files only.

```toml
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[solver.http]
type = "http-01"
listen = "[::]:80"

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
solver = "http"
key_path = "/etc/certforge/keys/mail.key"
key_mode = "0640"
key_group = "postfix"
cert_path = "/etc/certforge/certs/mail.pem"
```

### How the files are written

certforge never changes a file in place. It writes the new one next to it,
as `.mail.key.certforge-` and six random characters for `mail.key`, sets its
owner and its mode, writes it to the disk, and only then renames it over the
old one. Until it has its owner and its mode, the file is empty and open to
certforge alone. So a service that reads a file finds the old one or the
new one, whole, and a full disk or a run that is killed leaves the old one.

- A new certificate and a new key are both written before either is
  renamed, the key first and the certificate right after it. When the
  second rename fails, certforge puts the old key back. A service that
  loads the two in the instant between the renames gets a pair that doesn't
  match: reload it with a [hook](#hooks), which runs after both. A renewal
  that keeps its key replaces the certificate alone.
- A run that is killed can leave a temporary file behind, whose mode is no
  wider than that of the file it was for. certforge removes it when it next
  writes that file.
- certforge needs to write to the directory of each file. Where a path is a
  symbolic link, it replaces the file that the link points to.
- The new file is another file under the same name. A hard link to the old
  one, or a mount of that one file, as into a container, keeps the old
  contents: mount the directory. An access control list of the old file is
  gone too: set it as the default of the directory, with `setfacl -d`.

## Encrypted credentials

A setting that ends in `_credential` names a file that `systemd-creds`
encrypts: the account
([`account_key_credential`](configuration.md#acmeaccount_key_credential)),
a TSIG secret
([`tsig_key_credential`](configuration.md#dnsnametsig_key_credential)) and
a private key ([`key_credential`](configuration.md#certificatekey_credential)).
certforge runs `systemd-creds decrypt` to read one and `systemd-creds
encrypt` to write one. The key of the encryption is that of the host, in
`/var/lib/systemd/credential.secret`, and that of its TPM2 chip if it has
one, so a credential can be read on the host that wrote it only: a copy
restores nothing on another machine. `/etc/credstore.encrypted` is a
directory that systemd searches for encrypted credentials, and the one
that the examples use.

A secret that certforge reads, such as the TSIG key, is encrypted once, as
root, from a plain file that is deleted afterwards:

```sh
sudo mkdir -p /etc/credstore.encrypted
sudo systemd-creds encrypt /etc/certforge/tsig.key /etc/credstore.encrypted/dns-tsig-key
sudo rm /etc/certforge/tsig.key
```

```toml
[dns.main]
server = "ns1.example.com"
zone = "example.com"
tsig_key_credential = "/etc/credstore.encrypted/dns-tsig-key"
tsig_key_name = "certforge."
```

A credential carries the name of its file, `dns-tsig-key` here, and
systemd checks that name when it decrypts it. certforge reads a credential
under the name of its file, and writes the key of a certificate the same
way, so a service loads that key under the name of its file too, in a
drop-in that `sudo systemctl edit nginx` opens:

```ini
[Service]
LoadCredentialEncrypted=web-tls-key:/etc/credstore.encrypted/web-tls-key
```

The service then reads the key from `$CREDENTIALS_DIRECTORY/web-tls-key`,
which is `/run/credentials/nginx.service/web-tls-key`. systemd decrypts the
credential when the service starts, so the service gets a new key at a
restart: a certificate whose key changes, with `rotate_key`, uses a
`systemd-restart` hook. The certificate itself is a plain file.

## Hooks

A hook tells a service that its certificate changed. Hooks run after a
renewal only, and not after a run that renewed nothing.

- An **inline hook**,
  [`[[certificate.hook]]`](configuration.md#certificatehook), runs right
  after its certificate was renewed and its TLSA records published.
- A **named hook**, [`[[hook]]`](configuration.md#hook), which certificates
  name in [`hooks`](configuration.md#certificatehooks), runs once at the
  end of the run if any of them was renewed, after all the renewals. A
  service that uses several certificates is reloaded once.

```toml
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[solver.http]
type = "http-01"
listen = "[::]:80"

[[hook]]
name = "reload-postfix"
type = "systemd-reload"
unit = "postfix.service"

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
solver = "http"
key_path = "/etc/certforge/keys/mail.key"
cert_path = "/etc/certforge/certs/mail.pem"
hooks = ["reload-postfix"]

[[certificate]]
name = "imap"
domains = ["imap.example.com"]
solver = "http"
key_path = "/etc/certforge/keys/imap.key"
cert_path = "/etc/certforge/certs/imap.pem"
hooks = ["reload-postfix"]

  [[certificate.hook]]
  type = "command"
  command = ["/usr/local/bin/deploy-cert", "--name", "imap"]
```

`systemd-reload` and `systemd-restart` reload or restart a unit through
D-Bus, and leave alone a unit that isn't active, so that a renewal doesn't
start a service that was stopped. A service that reads its certificate
again on a reload takes `systemd-reload`, and one that doesn't,
`systemd-restart`. A `command` runs a program as root, without a shell,
and certforge waits for it to exit. It gets no word of which certificate
was renewed, other than its arguments.

A hook that fails is logged, at `error`, and the other hooks run all the
same, but the run ends with the status 1 ([When a renewal
fails](#when-a-renewal-fails)). The next run doesn't try the hook again, as
the certificate is renewed. [A dry run](configuration.md#a-dry-run) runs no
hook, and logs what it would run.

## When a renewal fails

A certificate that fails to renew is logged at `error`, as
`certificate renewal failed`, with the name of the certificate and why
([Troubleshooting](troubleshooting.md)). A renewal that fails before the
CA issues the certificate leaves the certificate and the key as they were.
The other certificates go on, and the next run tries it again.

Once it has tried every certificate, `renew` exits with the status 1 if
anything failed, and so does `issue`: a renewal, the TLSA records of a
certificate that was renewed, or a hook. The error that ends the run says
how many failed and names them:

```
Error: 2 failed: the renewal of mail, the hook reload-nginx
```

`certforge.service` then ends as failed, `systemctl status certforge` and
`systemctl --failed` show it, and an `OnFailure=` of the service fires. It
counts as failed until the next run that goes well. A run also fails when
it can't go on: a configuration that certforge refuses, or, once a
certificate is due, an account that it can neither load nor register.
Nothing due is no failure, and neither is a key rotation that waits for its
TLSA records.

TLSA records and hooks that failed aren't tried again by the next run,
which finds the certificate renewed and ends well: publish the records
with `certforge dane-publish`, and reload the service by hand.

To notice more than the service does:

- `journalctl -u certforge -p err` lists what went wrong, and a monitoring
  system that reads the journal can alert on it.
- `sudo certforge status` says `NEEDS RENEWAL` for a certificate whose time
  has come or whose `domains` changed. After the day's run, that is a
  certificate that failed, or one whose key rotation waits for its TLSA
  records.
- `sudo certforge account show` fails when the account doesn't load, which
  `renew` notices only once a certificate is due.
- A check from the outside on the certificate that a service presents,
  and on its expiry, covers a hook that didn't reload the service too.
- `certforge dane-check` exits with the status 1 when a TLSA record is
  missing or wrong, or its certificate isn't there ([Checking the records](dane.md#checking-the-records)).

## Backups

Back up `/etc/certforge`: the configuration, the account, the TSIG secret
and the keys. A certificate can be issued anew, but a lost key is replaced
by a new one, which changes the TLSA records of DANE at the next renewal
without pre-publication. A lost account file is replaced by a new account
when the next certificate is due. A file of either that exists but doesn't
load is replaced by nothing: certforge stops, and says why ([An account or
a key that doesn't
load](troubleshooting.md#an-account-or-a-key-that-doesnt-load)).

Credentials in `/etc/credstore.encrypted` can be read on their host only,
so a copy of them restores nothing on another machine. Keep a plain copy
of what they hold where backups are kept safe, or plan to make new ones.

`/var/lib/certforge` holds a key rotation in progress only.

## The network

certforge connects:

- to the CA, over HTTPS, when a certificate is due, and for the commands
  `account`;
- to the server of each DNS client that a renewal needs, over TCP, port 53
  by default;
- to nothing else, and the CA connects to it only for HTTP-01, on port 80,
  and TLS-ALPN-01, on port 443, while it runs.

Host names, the server of a DNS client among them, are looked up through
the resolver of the system.
