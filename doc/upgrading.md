# Upgrading

## Versions

A version of certforge is `1.N`, where N counts the commits of certforge,
so versions only go up, though not one by one. The first number goes up
only when a host can't upgrade without changing its setup, such as a
setting that is renamed. What an upgrade to a release asks of an operator
is in [What each upgrade asks](#what-each-upgrade-asks) below, and in the
notes of the release, on its [GitHub
release](https://github.com/rkivalin/certforge/releases) and in its signed
tag. A release that this page doesn't list asks nothing: installing it is
the upgrade.

## Upgrading a host

1. Read what the releases since the one that runs ask, below.
2. Install the new release:
   - Debian and Ubuntu: `sudo apt install ./certforge_<version>-1_amd64.deb`.
     Where the example configuration changed, the package manager asks about
     an edited `/etc/certforge/config.toml`, and keeps it by default. An
     upgrade without a terminal stops at that question, unless `apt-get
     install` has the option `-o Dpkg::Options::=--force-confold`. `sudo dpkg
     --force-confold --configure -a` finishes one that stopped.
   - Arch Linux: `sudo pacman -U certforge-<version>-1-x86_64.pkg.tar.zst`.
     The new example configuration goes next to the edited one, as
     `config.toml.pacnew`.
   - The binary: replace `/usr/bin/certforge`.
3. Check the configuration with the new version: `sudo certforge
   config-check`.

certforge doesn't run between the runs of its timer, so nothing needs a
restart: the next run is the new version.

## What each upgrade asks

Newest first.

### After 1.107

An upgrade from `1.107` or older:

- **`pre_publish = true` with `selector = "full"` is refused** in a DANE
  block, where it never did anything, and every command stops at it, the
  timer's too. Remove `pre_publish` from that block, which leaves its
  records as they are; [Key rotation](dane.md#key-rotation) says how to
  have them published ahead of a new key. `sudo certforge config-check`
  passes once no such block is left.

### After 1.91

An upgrade from `1.91` or older:

- **An RSA key that certforge didn't make may be refused**, if its numbers
  don't fit each other, and the renewal then fails. After the upgrade, run
  `sudo certforge --dry-run issue --name <name>` for each certificate with
  such a key file: it asks the CA nothing, and says `failed to load the
  private key from …` for a key that is refused. Put a sound key in its
  place, or remove it so that certforge makes a new one, and run `sudo
  certforge issue --name <name>` right away. With DANE, remove the TLSA
  records and wait their TTL before you remove the key ([An account or a key
  that doesn't
  load](troubleshooting.md#an-account-or-a-key-that-doesnt-load)).
- **A CA whose own certificate comes from emSign may be refused**, as the
  private keys of some of emSign's intermediate authorities are known. `sudo
  certforge account show` then fails with an error that has `CertDistrusted`
  in it after the upgrade. Use another CA: write its
  [`directory_url`](configuration.md#acmedirectory_url), and give it an
  [`account_key_path`](configuration.md#acmeaccount_key_path) of its own.

### 1.N, from 0.x

From `0.9.0` or earlier, read [the list below](#from-090-or-earlier) first.

Before the upgrade, run `config-check` of the new version, from [the archive
of the binary](install.md#the-binary), on the configuration, and correct
what it names: `sudo ./certforge config-check`. Every command of 1.N, the
timer's too, stops at these, which 0.x took:

- **A key that certforge doesn't know**, such as a misspelled setting, or
  one in the wrong table. 0.x ignored it, so correcting it may change what
  certforge does.
- **The DANE usages `ta` and `pkix-ta`**, whose records never matched what a
  client looks for. Write [`usage =
  "ee"`](configuration.md#certificatedaneusage) in place of `ta`, and `usage
  = "pkix-ee"` in place of `pkix-ta`. After the upgrade, run `sudo certforge
  dane-publish`, which replaces the wrong records.

What else to do:

- **`renew` and `issue` exit with the status 1 when something failed**: a
  renewal, its TLSA records, or a hook. 0.x exited with 0, so failures that
  it only logged now show, and an `OnFailure=` starts to fire. Run `sudo
  systemctl start certforge` after the upgrade, and correct what `systemctl
  status certforge` shows ([When a renewal
  fails](production.md#when-a-renewal-fails)).
- **An account or a key that doesn't load stops certforge.** 0.x wrote a new
  one over it. `sudo certforge account show` says whether the account loads
  ([An account or a key that doesn't
  load](troubleshooting.md#an-account-or-a-key-that-doesnt-load)).
- **A certificate whose names aren't those of its `domains` is renewed at the
  next run**, where 0.x waited for its expiry. `sudo certforge status` shows
  it as `NEEDS RENEWAL (domains changed: …)`: make sure that every name in
  `domains` still passes its challenge, or remove it.
- **Files are replaced, not written in place.** A certificate or a key that
  is mounted into a container or a unit as a single file keeps the old
  contents after a renewal: mount its directory instead. Hard links and
  access control lists need a change too ([How the files are
  written](production.md#how-the-files-are-written)).
- **The text of an entry in the journal has no time and no level.** A filter
  or a log pipeline that reads the level from the text no longer finds it:
  use the priority of the entry, `PRIORITY`, which is 3 for an error, 4 for
  a warning and 6 for information. `journalctl -u certforge -p warning` then
  lists the problems of the runs since the upgrade.
- **The state file and encrypted credentials have the mode `0600`.** Whatever
  reads them as another user than root needs another way.
- **Scripts and other units that run certforge:**
  - The log goes to the standard error, and the standard output has the
    results alone: write `certforge renew 2>file` in place of `certforge
    renew >file`.
  - `--name` with a name that no certificate has is an error, where 0.x did
    nothing. `sudo certforge status` prints the names.
  - `dane-check` exits with the status 1 for a certificate that has no file.
- **A script that downloads the archive** needs its new name,
  `certforge-<version>-x86_64-linux.tar.gz` or
  `certforge-<version>-aarch64-linux.tar.gz`. The binary is in a folder of
  the same name in it.
- **A package built from the source**, which has no `PKGBUILD` and no
  `debian` folder any more: install the package of the release.

### From 0.9.0 or earlier

Besides the above, newest first:

- **0.10.0:** the hooks `systemd-reload` and `systemd-restart` leave a unit
  that isn't active alone. A hook that was there to start a stopped service
  no longer does.
- **0.7.0:** certforge sets the mode of each key file to `0600` and of each
  certificate file to `0644` at every run. A key that was made readable to a
  group by hand, for a service, becomes readable to root alone at the first
  run: set [`key_mode`](configuration.md#certificatekey_mode) and
  [`key_group`](configuration.md#certificatekey_group) before the upgrade.
- **0.6.0:** `dane-check` asks the DNS server and exits with the status 1
  when a record is missing or differs. To print the expected records, use
  `certforge --dry-run dane-publish`. `account show` no longer registers an
  account: use `account create`. The command `init` is gone.
- **0.4.0:** the configuration has another shape, and is written anew, after
  the [example](../examples/config.toml) and
  [Configuration](configuration.md). The DNS servers are [DNS
  clients](configuration.md#dnsname), each with its zones, in place of
  `[dns.defaults]` and `[dns.zones.*]`. Every domain needs a
  [solver](configuration.md#solvername), as DNS-01 is no longer implied, and
  a DANE block names its DNS client in
  [`dns`](configuration.md#certificatedanedns).
