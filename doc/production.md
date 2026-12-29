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
   days by default, whose names aren't those of its
   [`domains`](configuration.md#certificatedomains), or which isn't for the
   key that is in place, each with its TLSA records and its inline hooks;
3. runs the named hooks that the renewals triggered.

`sudo certforge --dry-run renew` says what the next run would do, and does
none of it ([A dry run](configuration.md#a-dry-run)).

A certificate that wasn't renewed is tried again at the next run, the next
day. With a certificate of 90 days and the default of 30, a certificate is
renewed when it is 60 days old, and a renewal that keeps failing has 30
days of runs before the certificate expires. A shorter certificate needs a
shorter window, about a third of its life, and perhaps a timer that runs
more often ([The systemd units](configuration.md#the-systemd-units)).

After a change of `domains`, the next run renews the certificate. A change
of another setting, such as `key_type` or `profile`, waits for the next
renewal. `sudo certforge issue --name mail` renews a certificate at once.

## Files and permissions

| File                                                        | Mode          | Written                               |
| ----------------------------------------------------------- | ------------- | ------------------------------------- |
| [`key_path`](configuration.md#certificatekey_path)          | `0600`        | when a key is made                    |
| [`cert_path`](configuration.md#certificatecert_path)        | `0644`        | at each renewal                       |
| [`account_key_path`](configuration.md#acmeaccount_key_path) | `0600`        | when the account is registered        |
| [Encrypted credentials](#encrypted-credentials)             | `0600`        | as the plain file in their place is   |

The service runs as root, and writes all of them. No path can be under
`/home`, `/root` or `/run/user`, which the service can't see. Keep the keys
in a directory that only root can enter, such as `/etc/certforge/keys` with
the mode `0700`, unless a service reads its key as a user of its own. Such a
service needs the key readable by its group, and the directories on the way
to it open to that user, as certforge sets the files only:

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

The modes of the key and of the certificate are defaults, which
[`key_mode`](configuration.md#certificatekey_mode) and
[`cert_mode`](configuration.md#certificatecert_mode) change, and
`key_owner`, `key_group`, `cert_owner` and `cert_group` set their owners.
certforge sets them at each run of `renew` or `issue`, so a change made to
the files by other means lasts until the next run. An owner or a group that
isn't set stays as it is.

Files are replaced, not changed in place. To give one to a container, mount
its directory: a mount of the file alone keeps the old contents ([How the
files are written](#how-the-files-are-written)).

## Encrypted credentials

A setting that ends in `_credential` names a file that `systemd-creds`
encrypts: the account
([`account_key_credential`](configuration.md#acmeaccount_key_credential)),
a TSIG secret
([`tsig_key_credential`](configuration.md#dnsnametsig_key_credential)) and
a private key ([`key_credential`](configuration.md#certificatekey_credential)).

**Only the host that wrote a credential can read it.** Its key is that of
the host, in `/var/lib/systemd/credential.secret`, and that of its TPM2 chip
if it has one, so a copy of the file restores nothing on another machine
([Backups](#backups)).

certforge encrypts the account and the keys that it makes. A secret that it
only reads, such as the TSIG key, is encrypted once, as root, from a plain
file that is deleted afterwards:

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

A credential carries the name of its file, `dns-tsig-key` here, and can't be
read once the file is renamed. A service loads the key of a certificate
under the name of its file too, in a drop-in that `sudo systemctl edit
nginx` opens:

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
and certforge waits for it to exit.

When a hook fails, the other hooks run all the same, and the next run
tries it again ([When a renewal fails](#when-a-renewal-fails)).

## When a renewal fails

certforge sends no message to anybody. A certificate whose renewal keeps
failing expires, unless somebody or a monitoring system notices it in time
([How to notice it](#how-to-notice-it)).

A failed renewal is logged at `error`, as `certificate renewal failed`, with
the name of the certificate and why ([Troubleshooting](troubleshooting.md)).
One that fails before the CA issues the certificate leaves the certificate
and the key as they were. The other certificates go on, and the next run
tries it again. A certificate that was issued and couldn't be written is
kept, and the next run puts it in place without a new order.

Once it has tried every certificate, `renew` exits with the status 1 if
anything failed, and so does `issue`: a renewal, the TLSA records of a
certificate that was renewed, or a hook. The error that ends the run names
what failed:

```
Error: 2 failed: the renewal of mail, the hook reload-nginx
```

A run that can't go on ends at once and exits with 1 too: certforge refuses
the configuration, or, once a certificate is due, can't load the account or
reach the CA. The log then has its `Error:` alone, so an alert on
`certificate renewal failed` misses it.

**TLSA records and hooks that failed are tried again by the next run**, and
by each one after it until they succeed, without another renewal. When a
`[[certificate.hook]]` failed, every one of that certificate runs again. To
have it sooner, publish the records with
`sudo certforge dane-publish --name mail`, and reload the service by hand.

### How to notice it

- `certforge.service` ends as failed when `renew` exits with 1.
  `systemctl --failed` shows it, monitoring of failed units finds it, and an
  `OnFailure=` of the service fires. It counts as failed until the next run
  that goes well.
- `journalctl -u certforge -p err` lists what went wrong, and a monitoring
  system that reads the journal can alert on it.
- A check from the outside on the certificate that a service presents,
  and on its expiry, also finds a timer that isn't on and a hook that didn't
  reload the service.
- `sudo certforge status` says `NEEDS RENEWAL` for a certificate whose time
  has come, whose `domains` changed or whose key doesn't match. After the
  day's run, that is a certificate that failed, or one whose [key
  rotation](dane.md#key-rotation) waits for its TLSA records.
- `sudo certforge dane-check` exits with the status 1 when a TLSA record is
  missing or wrong ([Checking the
  records](dane.md#checking-the-records)).

## Backups

Back up `/etc/certforge`: the configuration, the account, the TSIG secret
and the keys. certforge makes a new account and new keys in place of files
that are gone, and with [DANE](dane.md#renewals), a new key changes the TLSA
records.

A copy of `/etc/credstore.encrypted` restores nothing on another machine.
Keep a plain copy of what the credentials hold where backups are kept safe,
or plan to make new ones.

## The network

certforge connects:

- to the CA, over HTTPS, when a certificate is due, and for the commands
  `account`;
- to the server of each DNS client that a renewal needs, over TCP, port 53
  by default;
- to nothing else, and the CA connects to it only for HTTP-01, on port 80,
  and TLS-ALPN-01, on port 443, while it runs.

## Advanced

### How the files are written

certforge writes the new file next to the old one, under a temporary name,
and then renames it over the old one. So a service finds the old file or
the new one, whole, and a full disk or a run that is killed leaves the old
one.

- A new key and its certificate are renamed one right after the other. A
  service that loads them in between gets a pair that doesn't match: reload
  it with a [hook](#hooks), which runs after both.
- certforge needs to write to the directory of each file. Where a path is a
  symbolic link, it replaces the file that the link points to.
- The new file is another file under the same name. A hard link to the old
  one, or a mount of that one file, as into a container, keeps the old
  contents. An access control list of the old file is gone too: set it as
  the default of the directory, with `setfacl -d`.
