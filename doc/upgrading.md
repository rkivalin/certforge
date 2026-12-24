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
     An example configuration that changed doesn't replace the one in
     `/etc/certforge` that was edited: the package manager asks.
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

### After 1.91

An upgrade from `1.91` or older:

- **An RSA key whose private exponent doesn't fit its other numbers fails the
  renewal.** certforge checks an RSA key in full when it loads the file,
  where it signed with such a key before. It never made one itself: this is
  about a key file that came from elsewhere
  ([`key_path`](configuration.md#certificatekey_path)). The renewal fails
  with `failed to load the private key from …`, and only once the certificate
  is due, so check the key when you upgrade. With the new version, `sudo
  certforge --dry-run issue --name <name>` fails with that message, without
  asking the CA. `certforge config-check` doesn't read the keys. For a key in
  a plain file, `openssl rsa -check -noout -in <file>` prints `RSA key not
  ok`, and exits with the status 0 all the same. Put a sound key in the place
  of such a file, or remove it so that certforge makes a new one, and run
  `sudo certforge issue --name <name>` right away: a certificate that isn't
  due keeps its old key, and a service needs the two to fit. When that
  command ends well, it is done. For a certificate with DANE, a new key means
  new TLSA records ([An account or a key that doesn't
  load](troubleshooting.md#an-account-or-a-key-that-doesnt-load)). A
  certificate with [`rotate_key`](configuration.md#certificaterotate_key)
  gets a new key at every renewal, and is not affected.
- **A CA whose certificate is under one of eight intermediate authorities of
  emSign is refused.** The private keys of these authorities are known
  (RUSTSEC-2026-0382), and rustls-webpki, which verifies the certificate of
  the CA's server, has refused every chain with one of their public keys
  since its version 0.103.16. Its source names them `EMDVTLSCAG3`,
  `EMEVTLSCAG3`, `EMOVTLSCAG3` and `EMOVCSCAG3`, each with `B` and with `C`.
  certforge can order nothing from such a CA. `sudo certforge account show`
  with the new version asks the CA, and fails for such a CA with `client
  error (Connect)`, which doesn't name the cause. `config-check` and a dry
  run don't ask the CA. Until the CA has another certificate, the way out is
  another CA: write its
  [`directory_url`](configuration.md#acmedirectory_url), and give it an
  [`account_key_path`](configuration.md#acmeaccount_key_path) of its own, as
  the account file names the CA that it belongs to.

### 1.N, from 0.x

- **The numbering changes.** After 0.10.0 comes `1.N`, and each later
  release a higher N ([Versions](#versions)). Package managers take `1.N`
  as newer than every 0.x.
- **Releases are signed.** `SHA256SUMS.asc` signs the checksums of each
  release, and its tag is signed with the same key ([Checking a
  download](install.md#checking-a-download)).
- **The files of a release have new names.** The archives of the binary
  are `certforge-<version>-x86_64-linux.tar.gz` and
  `certforge-<version>-aarch64-linux.tar.gz`, in place of
  `certforge-amd64.tar.gz` and `certforge-arm64.tar.gz`, and hold the units
  and the example configuration next to the binary. The packages keep
  their names, `certforge_<version>-1_amd64.deb` and `_arm64.deb`, and
  `certforge-<version>-1-x86_64.pkg.tar.zst`, which now has an aarch64
  sibling, `certforge-<version>-1-aarch64.pkg.tar.zst`. A script that
  downloads a release by the name of a file needs the new names.
- **The `.deb` looks after the timer.** An upgrade keeps `certforge.timer`
  enabled or disabled as it was, restarts it if it is enabled or runs, and
  lets a renewal that is running finish. A first install leaves the timer
  disabled, to be enabled once the configuration is filled in
  ([Turning on the timer](install.md#turning-on-the-timer)), and removing
  the package stops it.
- **The `.deb` asks about an edited configuration.** The example
  configuration changed since 0.10.0, so the package manager asks whether
  to replace `/etc/certforge/config.toml`: keep the one that is there,
  which is the default answer.
- **The packages bring two directories**, `/etc/certforge/certs`, which
  only root may write to, and `/var/lib/certforge`, which only root may
  enter. Where they exist, they keep the modes that they have.
- **The packages name what they depend on**: glibc 2.34 or later and
  libgcc, which Debian 12, Ubuntu 22.04 and their successors have. The
  `.deb` no longer depends on the `systemd` package, nor the Arch package
  on `systemd-libs`.
- **The DANE usages `ta` and `pkix-ta` are refused.** certforge can't
  publish a record of the authority's certificate, which these usages name:
  the record that it published for them was made from the server's own
  certificate, and never matched what a client looks for. A configuration
  with one of them stops every command. In its DANE block, write
  [`usage = "ee"`](configuration.md#certificatedaneusage) in place of `ta`,
  or leave the line out, as `ee` is the default, and `usage = "pkix-ee"` in
  place of `pkix-ta`. Then run `sudo certforge dane-publish`, which puts
  the right record in place of the wrong one: a renewal does it only once
  the certificate is due.
- **Files are replaced, not written in place**
  ([How the files are written](production.md#how-the-files-are-written)).
  A certificate or a key that is mounted into a container or a unit as a
  single file, such as with `-v …/mail.pem:/etc/ssl/mail.pem` or
  `BindReadOnlyPaths=`, keeps the old contents after a renewal: mount its
  directory instead. Replace a hard link to one with a symbolic link, and
  an access control list on one with a default list on its directory, which
  new files get.
- **`renew` and `issue` exit with the status 1 when something failed**: a
  renewal, the TLSA records of a renewed certificate, or a hook. 0.x exited
  with 0 as long as the run could start. `certforge.service` now ends as
  failed, so monitoring of failed units and an `OnFailure=` start to fire,
  and a script that takes any status but 0 for a run that didn't start needs
  a look ([When a renewal
  fails](production.md#when-a-renewal-fails)). Run `sudo systemctl start
  certforge` after the upgrade, and correct what `systemctl status certforge`
  shows, such as a hook for a service that isn't there any more, which 0.x
  only logged.
- **A certificate whose names aren't those of its `domains` is renewed at the
  next run.** 0.x waited for its expiry. `sudo certforge status` of the new
  version shows such a certificate as `NEEDS RENEWAL (domains changed: …)`:
  make sure that every name in `domains` still passes its challenge, or
  remove it.
- **`dane-check` exits with the status 1 for a certificate that has no
  file**, whose records it can't check. 0.x passed over it.
- **`--name` with a name that no certificate has is an error**, and the
  command exits with the status 1. 0.x did nothing and exited with 0, so a
  script may have named a certificate that isn't there for a long time.
  Compare the names in scripts, timers and drop-ins with those that `sudo
  certforge status` prints, and correct or remove the others.
- **The log goes to the standard error.** 0.x wrote it to the standard
  output, among the results of the commands, which now has the results
  alone. The journal of the service has both, as before. Where a script or a
  crontab keeps or reads the log, take the standard error: write `certforge
  renew 2>file` in place of `certforge renew >file`, or `>file 2>&1` for
  both ([The log](configuration.md#the-log)). A drop-in that sets
  `StandardOutput=` alone needs no change, as the standard error follows it.
- **A key that certforge doesn't know is refused.** 0.x ignored a misspelled
  setting, or one in the wrong table, such as a `default_solver` below
  `[acme]` or a `propagation_delay` in an `http-01` solver. Now every
  command stops at one, with ``unknown field `…` `` and its line, and
  nothing is renewed until it is gone. Before the upgrade, run
  `config-check` of the new version, from the archive of the binary, on the
  configuration: `sudo ./certforge config-check`. Remove or correct what it
  names. A setting that now takes effect may change what certforge does.
- **The RSA key types are named `rsa-2048` and `rsa-4096`.** 0.x took
  `rsa2048` and `rsa4096`, though it could issue no certificate with them.
  A configuration with one of these names stops every command: write the
  new name in [`key_type`](configuration.md#certificatekey_type).
- **An account or a key that doesn't load stops certforge.** 0.x took a
  file that it couldn't read, decrypt or parse for a missing one, and wrote
  a new account or a new key over it. Now `failed to load the ACME account
  from …` ends a run that has a certificate to order, `failed to load the
  private key from …` fails the renewal of the certificate, and the file
  stays as it is. Restore the file from a backup, or remove it so that
  certforge makes a new one. For a certificate with DANE, a new key means
  new TLSA records, and clients that still have the old ones refuse the
  certificate until their TTL has passed ([An account or a key that doesn't
  load](troubleshooting.md#an-account-or-a-key-that-doesnt-load)).
  `certforge account show` says whether the account loads.
- **`key_owner`, `key_group`, `cert_owner` and `cert_group` with a name that
  the system doesn't have** fail a renewal before it orders a certificate.
  0.x wrote the certificate first.
- **The state file and encrypted credentials have the mode `0600`**, in
  place of what the umask gave them. Whatever reads them as another user
  than root needs another way.
- **`certforge --version` prints the version**, which 0.x had no option
  for.
- **The source has no `PKGBUILD` and no `debian` folder any more**, and no
  `CHANGELOG.md`: the notes of a release are in its tag and on its page on
  GitHub. Where `makepkg -si` or `dpkg-buildpackage` built a package from
  a checkout, install the package of the release.

### 0.10.0

- The hooks `systemd-reload` and `systemd-restart` leave a unit that isn't
  active alone. A hook that was there to start a stopped service no longer
  does.
- The service no longer has `ProtectSystem=strict`, so it may write to the
  paths of the configuration wherever they are. A drop-in that added
  `ReadWritePaths=` for them can go.

### 0.7.0

- certforge sets the mode of each key file to `0600` and of each
  certificate file to `0644` at every run, unless
  [`key_mode`](configuration.md#certificatekey_mode) and
  [`cert_mode`](configuration.md#certificatecert_mode) say otherwise. A
  key that was made readable to a group by hand, for a service, becomes
  readable to root alone at the first run of 0.7.0: set `key_mode` and
  [`key_group`](configuration.md#certificatekey_group) before the upgrade.

### 0.6.0

- The command `init` is gone.
- `dane-check` queries the DNS server and exits with the status 1 when a
  record is missing or differs. A script that ran it to print the expected
  records uses `certforge --dry-run dane-publish` instead.
- `account show` no longer registers an account when there is none: it
  fails.

### 0.4.0

The configuration changed its shape, and a configuration of 0.3.0 or
before has to be written anew, after the [example](../examples/config.toml)
and [Configuration](configuration.md):

- The DNS servers are named DNS clients,
  [`[dns.<name>]`](configuration.md#dnsname), each with its zones in
  `zone` or `zones`, in place of `[dns.defaults]` and `[dns.zones.*]`.
  certforge no longer finds the zone of a name by itself.
- Challenges are answered by named solvers,
  [`[solver.<name>]`](configuration.md#solvername), which certificates
  name in `solver` or `solvers`, or which
  [`default_solver`](configuration.md#default_solver) names for all.
  Without them, no domain has a solver: DNS-01 is no longer implied.
- A DANE block names its DNS client in
  [`dns`](configuration.md#certificatedanedns).
