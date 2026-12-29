# AGENTS.md

## Project

certforge is an ACME client for a Linux server that runs systemd. It
obtains certificates from a certificate authority, Let's Encrypt unless
the configuration names another, and renews them. It answers DNS-01 with
dynamic updates of the DNS signed with TSIG, HTTP-01 from a server of
its own or a web server's directory and TLS-ALPN-01 from a server of its
own, publishes the TLSA records of DANE through the same updates, can keep
keys and secrets as systemd credentials, and reloads the services that use
a certificate. It runs as root, and only for a moment: `certforge.timer` starts `certforge.service`,
which is `certforge renew`, once a day, and it renews what is due and
exits. One TOML file, `/etc/certforge/config.toml`, says what to do, and
`/var/lib/certforge` holds the state between runs.

It is a single Rust binary (tokio, instant-acme, hickory-dns, rcgen, rustls
with aws-lc-rs, rsa, zbus). There is no design document: `doc/` is
the documentation for operators, and a change that they see, such as a
setting, a command, a file that a run writes or a message that the docs
quote, changes it in the same commit, by the rules of
[Documentation](#documentation). `doc/reference.json` is made from the code
and changes with it, as [The reference](#the-reference) says. A defect
that a release ships with goes into a section "Known problems" at the end
of `doc/troubleshooting.md`, which the other pages point to where a setting
has one (`grep -rn known-problems README.md doc/`). There is none now. A
commit that fixes a listed problem removes its entry, and the pointers to
it, in the same commit, and the section with its last entry.

## Layout

- `src/main.rs` is the command line: it parses the arguments of `cli.rs`,
  sets up logging, loads the configuration and runs a command. `status`,
  `config-check`, `dane-publish`, `dane-check` and `account` are there,
  and `renew` and `issue`, which is a forced renewal of one certificate,
  are in `renew.rs`. There is no library crate: the tests are unit tests
  in the modules, but for `tests/logging.rs`, `tests/exit_status.rs` and
  `tests/dry_run.rs`, which run the binary.
- `logging.rs` writes the log and the error that ends a run, both to the
  standard error. When `JOURNAL_STREAM` names that stream by its device and
  inode, as systemd does for a service, each line starts with the priority
  that the journal reads, `<3>` for an error, and has no time, level or
  color. The log has colors on a terminal alone. The standard output has
  what a command prints as its result, with `println!`, and nothing else, so
  that a script can read it: a message about the run goes to the log.
- `config.rs` reads the configuration and checks it, as every command
  does when it loads it: what refers to what, that each DNS-01 name and
  TLSA name falls in a zone of its DNS client, that no IP address has a
  DNS-01 solver, that no DANE usage names an authority. Each type of a table
  has `deny_unknown_fields`, so that a key that it doesn't have is refused.
- `renew.rs` is a run of `renew` or `issue`. For each certificate, it
  decides whether it is due, by its expiry and its names (`certs.rs`) and by
  the key in place, which it has to be for (`keys.rs`), and which key it
  gets (the one on disk, a new one, or a rotated one, whose
  TLSA records `pre_publish` publishes a run ahead). A dry run logs the
  rest and stops there. Otherwise it writes a new key beside its place and
  checks that the certificate can be written, so that what can fail on the
  host fails before the CA is asked, places the order through `acme.rs`,
  which wraps instant-acme and keeps the account, loaded or registered for
  the first order of the run, answers the challenges with the solvers of
  `solver/`, and then puts the certificate and the key in place (`files.rs`)
  with their modes and owners (`permissions.rs`), publishes the TLSA records
  (`dane.rs`) and runs the hooks (`hooks.rs`). What fails doesn't stop the
  rest, and the run ends with an error that names it all. `state.rs` keeps
  a key rotation, whose records are still to be published or wait for the
  TTL of the old ones, in `state.json` in the state directory, with its key
  in `pending/`, until the certificate is issued. It also keeps a
  certificate that was issued and couldn't be put in place, with its key if
  that is new, in `issued/`, where the next run takes it from in place of an
  order. And `state.json` has the `domains` of a certificate that the CA
  issued for other names, which isn't renewed for that difference again
  until `domains` changes, and the TLSA records and hooks that are to follow a
  renewal, from the moment that its files are in place: the state is saved
  before the first of them, and each run tries what is left until it
  succeeds. `dane-publish` removes the records that it published from it.
- `solver/` has a file for each challenge: `dns01.rs` adds and removes the
  TXT records, those of an order in one update for each zone, `http01.rs`
  serves the token from a server of its own or writes it under a webroot,
  and `tls_alpn01.rs` answers on TLS. A run gives each solver its challenges
  of an order together, and has it clean up all that it was given, also when
  it failed to present them.
- `dns/update.rs` sends dynamic updates and queries over TCP,
  `dns/tsig.rs` signs them all, queries included, with the TSIG key of a
  DNS client, and `dns/tlsa.rs` computes and formats a TLSA record.
- `keys.rs` generates and reads the keys of certificates, ECDSA and RSA.
  The crate rsa generates an RSA key and does nothing else: aws-lc-rs reads
  it and signs with it.
  `credentials.rs` reads a secret from its file, or with
  `systemd-creds decrypt` from an encrypted credential, and writes one.
  `files.rs` writes every file that a run writes: under a temporary name,
  with its mode and owner, and then renamed into its place.
  `hooks.rs` reloads or restarts a unit through systemd's D-Bus API, if
  the unit is active, or runs a command. `error.rs` has the kinds of
  error, with the words that start their messages.
- `reference.rs` and `reference_data.rs` are built in the tests alone, as
  [The reference](#the-reference) says, and so is `test_ca.rs`, a CA in
  memory that answers instant-acme's requests in the tests of `acme.rs` and
  `renew.rs`: it issues certificates, checks an HTTP-01 or TLS-ALPN-01
  challenge where a test names the address of the solver, fails a
  challenge or an order with the problem that a test gives it, leaves a
  request without an answer where a test asks for that, and calls what a
  test gives it when it issues a certificate, which it issues for other names
  than those of the order where a test says so.
- `examples/` holds what a package installs beside the binary: the units,
  `certforge.service` and `certforge.timer`, and the configuration,
  `config.toml`, with most settings in comments. The tests of the
  reference load it, and check each key that it names, in its comments
  too.
- `Dockerfile` builds a release for amd64 and arm64: the binary,
  cross-compiled on the build machine, its archives, and the `.deb` and
  Arch packages that `release/nfpm.yaml` describes, with the maintainer
  scripts of the `.deb` in `release/deb/`. It runs the tests again in the
  release build, on the build machine's platform only, once it has copied
  the binary of `cargo build` for the release: `cargo test` builds the
  binary anew, with the features of the dev-dependencies. Its build stage
  copies `tests/` for them, and `doc/`, `examples/` and `README.md`, which
  the tests of the reference read, and `.dockerignore` lets in only what
  the Dockerfile copies.
  `release/publish.sh` builds a release with it and publishes it, with the
  platforms that `release/publish.conf` names.
- `.cargo/config.toml` has every build in the checkout, that of the
  Dockerfile too, link the AWS-LC that the crate `aws-lc-sys` brings, not
  one of the system.
- `.github/workflows/ci.yml` runs the checks and the tests in the job
  `check`, and builds the release in the job `package`, as "Releases"
  says.
- `doc/` holds the documentation for operators, which `doc/README.md`
  lists: installing, configuration, challenges, DANE, running in
  production, troubleshooting and upgrading. `doc/configuration.md` has a
  heading for each setting, such as `` ### `certificate.key_type` ``,
  that the other pages link to. It is plain Markdown with relative links,
  so that it reads on GitHub and on a web site alike. The site shows it as
  of the latest release and writes that release's version in place of
  `<version>`: a command or a file name that needs a version of certforge
  writes `<version>`, never the number of a release, and in code only, as
  GitHub takes it for an HTML tag in prose and hides it. What only a
  reader on GitHub needs, such as where to find the version to put in its
  place, goes between the lines `<!-- github -->` and `<!-- /github -->`,
  which the site leaves out. `doc/reference.json` isn't written by hand:
  the code makes it, as [The reference](#the-reference) says, and the site
  shows the reference pages from it.

## Build and test

```sh
cargo build
cargo test
cargo run -- -c examples/config.toml config-check
```

- `cargo test` needs Rust and a C compiler, which builds the C library of
  aws-lc-rs, and nothing else: no network, no root and no systemd.
  It covers reading and checking the configuration (`config.rs`,
  with configurations written in the tests), TLSA records (`dns/tlsa.rs`),
  keys (`keys.rs`), reading a certificate (`certs.rs`), writing the files
  of a run (`files.rs`, `renew.rs`), loading or making an account
  and the limit on the time that the CA has for an answer (`acme.rs`, on a
  clock that the test sets forward), runs of `renew` and `issue` at a CA in
  memory, which checks the challenges of a solver that listens on loopback,
  and the updates that a DNS-01 solver sends for them (`renew.rs`), dry
  runs, which change nothing (`renew.rs`, `main.rs`, `tests/dry_run.rs`),
  the form of the log (`logging.rs`, and `tests/logging.rs` with files in
  place of the journal's stream), the TLS-ALPN-01 solver
  (`solver/tls_alpn01.rs`, with handshakes on loopback), the dynamic
  updates and queries that are sent, their signature and what is made of
  the answer (`dns/update.rs`, with a listener on loopback that answers as
  a test has it), a `dane-check` whose DNS server can't be asked
  (`tests/exit_status.rs`), the hooks that reload or restart a unit
  (`hooks.rs`, with a systemd of the tests' own that answers over a socket,
  or doesn't), what a run leaves for the next one, which are TLSA records and
  `command` hooks that failed and certificates that couldn't be written
  (`renew.rs`, `main.rs`), the key that a key rotation keeps between runs
  (`renew.rs`), `--version`, and the reference, against `doc/` and
  `examples/config.toml`.
  No test reaches an ACME server, a DNS server or the system bus, has a CA
  check a DNS-01 challenge, or runs `systemd-creds`, which is a program that
  fails in the tests: a change to those is tried against the CA and the DNS
  server below.
- `config-check`, `status`, and `renew`, `issue`, `dane-publish`,
  `account create` and `account deactivate` with `--dry-run` read files and
  do nothing else, so they run anywhere, with `-c` and `--state-dir` pointing
  at files of your own. Without it, `renew` and `issue` reach the CA and the
  DNS server, `dane-publish` the DNS server, and the two of `account` the CA.
  `dane-check` always reaches the DNS server, and `account show` the CA,
  whether or not `--dry-run` is there. Run those only as below, in a
  network namespace that has nothing but loopback, with a configuration
  whose `directory_url` is the local CA: a configuration without one uses
  Let's Encrypt's production. Never run them against Let's Encrypt, its
  staging environment included, or a real DNS server.

### The reference

`doc/reference.json` describes the configuration file, the command line
and the variables of the environment that certforge reads, for the
reference pages of the docs on kivalin.dev. Three places make it:

- `src/reference.rs` writes it, and its header describes the format, whose
  version is `FORMAT`, and the headings that the page of the configuration
  has. It knows nothing of certforge, which gives it what it has, and it
  is built in the tests alone:
  `#[cfg(test)] #[allow(dead_code)] mod reference;` in `main.rs`, with
  clap's `env` feature among the dev-dependencies. `FORMAT` goes up when a
  reader written for the format before would misread or refuse the file:
  when a member changes what it means, goes away or stops being required,
  and not when a member is added that an older reader can leave alone. The
  site refuses a format that it doesn't know, so a release that raises
  `FORMAT` is published only once the site reads it.
- `src/reference_data.rs` gives it certforge's parts: the configuration,
  the JSON Schema of the types of `config.rs`; the command line, from
  `Cli::command()`, so the doc comments of `cli.rs` are the help that the
  reference shows, as `--help` does; the environment, a list written by
  hand of `RUST_LOG`, `NO_COLOR`, `JOURNAL_STREAM`, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`, `DBUS_SYSTEM_BUS_ADDRESS` and `PATH`, which certforge
  reads itself or through its libraries; and the guides, the pages of
  `doc/` that explain them, `configuration.md`,
  `configuration.md#the-command-line` and
  `configuration.md#the-environment`.
- The types of `config.rs` derive the schema with schemars, among the
  dev-dependencies, under `cfg_attr(test, ...)`. The doc comment of a
  field is the description of its setting on the site, written for an
  operator, and serde's attributes give its name, its default and whether
  it is required. `schemars(...)` adds what serde doesn't say: that a
  list or a name can't be empty, that the port isn't 0, the default of
  `key_mode` and `cert_mode`, which the code holds as numbers and the file
  as strings, and the description of the tag `type`. The enums of a
  setting with a default derive `Serialize` in the tests as well, which
  schemars needs to write the default. `schemars(skip)` leaves out the DANE
  usages that `config-check` refuses by name, `ta` and `pkix-ta`, which the
  description of `usage` names, and would leave out a key type that the file
  takes and certforge can't use.

`CERTFORGE_UPDATE_REFERENCE=1 cargo test reference` writes
`doc/reference.json` again, and runs the other tests of `reference.rs` and
`reference_data.rs` with it. The tests below, in `reference_data.rs`, tie
the reference, `doc/configuration.md`, `keys.rs` and
`examples/config.toml` together, and fail with what differs:

- `describes_the_code_in_the_reference`: `doc/reference.json` is the
  reference that the code makes, to the byte.
- `has_a_heading_for_each_section_and_setting_in_the_guide`:
  `doc/configuration.md` has a heading for each section and each setting
  of the schema, and none for a name that the schema doesn't have, as the
  header of `reference.rs` says.
- `states_the_default_of_each_setting_in_the_guide`: under the heading of
  each setting, `doc/configuration.md` states the default that the schema
  has, as `Default: ` and the value in code, and no default for a setting
  that has none.
- `names_each_variable_of_the_environment_in_the_guide`:
  `doc/configuration.md` names each variable of the list in code.
- `has_the_page_and_the_heading_of_each_guide`: each guide is a page of
  `doc/`, with a heading for its fragment, by the anchor that GitHub gives
  it.
- `takes_the_key_types_that_certforge_can_use_and_no_other`: the schema of
  `key_type` has each type whose key `keys.rs` can make, read back and
  take the public key of, and no other.
- `takes_the_example_configuration`: certforge loads
  `examples/config.toml`, and the schema takes it.
- `names_only_what_the_schema_has_in_the_example`: each table and each key
  that `examples/config.toml` sets, in its comments too, is one that the
  schema has where the file puts it, and the schema takes its value. A
  line of prose in a comment names nothing, unless it starts with a bare
  key and `=`.

- `refuses_a_key_that_it_doesnt_know_in_every_table`: certforge refuses a key
  that it doesn't know in each table of the schema, and of each `type`. A
  new table goes into `EVERY_TABLE` too, which the test says.
- `takes_every_configuration_in_the_docs`: certforge loads each block of TOML
  in `doc/` and `README.md` that has an `[acme]`, and the schema has the keys
  of the others.

The tests check a value against the schema with a small validator of
their own, in `reference_data.rs`, which knows the keywords that the
schema has and refuses a key that a table doesn't have, as certforge does.
`refuses_what_the_configuration_doesnt_take` checks that it refuses what
it should, and `finds_the_keys_that_a_file_names_in_its_comments` how it
reads the lines of the example.

No test compares the descriptions of the schema with the prose of
`doc/configuration.md`, the command line with "The command line" there, or
the list of the environment with what the code and its libraries read:
nothing finds a variable that certforge starts reading. What
`config-check` refuses beyond a type, such as a name that refers to
nothing, is in `config.rs` and not in the schema, whose descriptions say
it. So, in the same commit:

- a setting, its type, its default or its doc comment in `config.rs`
  changes its section of `doc/configuration.md`, `examples/config.toml` if
  it shows the setting, and `doc/reference.json`;
- a key type that certforge comes to use goes into `KeyType::ALL`, and
  changes the description of `key_type`;
- an option, a command or the doc comment of one in `cli.rs` changes "The
  command line" in `doc/configuration.md`, and `doc/reference.json`;
- a variable of the environment that certforge starts or stops reading,
  itself or through a library, changes the list in `reference_data.rs`,
  "The environment" in `doc/configuration.md`, and `doc/reference.json`.

### Trying it locally

Pebble, the ACME test server of Let's Encrypt, and BIND run in containers
that share one network namespace with loopback alone, and certforge runs
in it too. Pebble asks BIND, which takes certforge's updates, for the
records of the challenges and for the addresses of names, so DNS-01, DANE,
HTTP-01 and TLS-ALPN-01 all work, the last two for names whose address is
`127.0.0.1` and for that address itself.
From the root of the checkout:

```sh
cargo build
try=$(mktemp -d)
head -c 32 /dev/urandom | base64 >"$try/tsig.key"
cat >"$try/named.conf" <<EOF
options {
  directory "/var/cache/bind";
  listen-on { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
};
key "certforge." { algorithm hmac-sha256; secret "$(cat "$try/tsig.key")"; };
zone "example.com" {
  type primary;
  file "/etc/bind/example.com.zone";
  journal "/var/cache/bind/example.com.jnl";
  update-policy { grant certforge. zonesub TXT TLSA; };
};
EOF
printf '%s\n' '$TTL 300' '@ SOA ns1 hostmaster 1 3600 600 86400 300' \
  '@ NS ns1' 'ns1 A 127.0.0.1' 'www A 127.0.0.1' >"$try/example.com.zone"
cat >"$try/config.toml" <<'EOF'
[acme]
directory_url = "https://localhost:14000/dir"
account_key_path = "/try/account.json"
contact = ["mailto:admin@example.com"]

[dns.local]
server = "127.0.0.1"
zone = "example.com"
tsig_key_path = "/try/tsig.key"
tsig_key_name = "certforge."

[solver.dns]
type = "dns-01"
dns = "local"
propagation_delay = 0

[solver.http]
type = "http-01"
listen = "127.0.0.1:5002"

[solver.tls]
type = "tls-alpn-01"
listen = "127.0.0.1:5001"

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
solver = "dns"
profile = "default"
key_path = "/try/mail.key"
cert_path = "/try/mail.pem"

  [[certificate.dane]]
  dns = "local"
  names = ["_25._tcp.mail.example.com"]

[[certificate]]
name = "www"
domains = ["www.example.com"]
solver = "http"
profile = "shortlived"
key_path = "/try/www.key"
cert_path = "/try/www.pem"

[[certificate]]
name = "tls"
domains = ["www.example.com", "127.0.0.1"]
solver = "tls"
profile = "default"
key_path = "/try/tls.key"
cert_path = "/try/tls.pem"
EOF
docker run -d --rm --name certforge-ca --network none \
  -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_AUTHZREUSE=0 \
  ghcr.io/letsencrypt/pebble -dnsserver 127.0.0.1:53
docker cp certforge-ca:/test/certs/pebble.minica.pem "$try/"
docker run -d --rm --name certforge-dns --network container:certforge-ca \
  -v "$try/named.conf:/etc/bind/named.conf:ro" \
  -v "$try/example.com.zone:/etc/bind/example.com.zone:ro" \
  internetsystemsconsortium/bind9:9.20
cf() {
  docker run --rm --network container:certforge-ca --user "$(id -u):$(id -g)" \
    -e SSL_CERT_FILE=/try/pebble.minica.pem \
    -v "$PWD/target/debug:/opt/certforge:ro" -v "$try:/try" debian:trixie-slim \
    /opt/certforge/certforge -c /try/config.toml --state-dir /try/state "$@"
}
cf issue --name mail   # DNS-01, then the TLSA record
cf dane-check
cf issue --name www    # HTTP-01, from certforge's own server
cf issue --name tls    # TLS-ALPN-01, for a name and an IP address
cf status
cf renew               # renews www, which is due, and not the others
docker rm -fv certforge-dns certforge-ca
rm -rf "$try"
```

- `cf` runs the binary of `cargo build` in the namespace, as the user
  that runs `docker`, so that what it writes in `$try` can be removed.
  `debian:trixie-slim` has glibc 2.41, so a build that needs a newer one
  runs in an image of the build machine's distribution instead. This says
  which version it needs:

  ```sh
  readelf -V target/debug/certforge | grep -o 'GLIBC_[0-9.]*' |
    sort -uV | tail -n 1
  ```

- certforge trusts the authorities that the system does, unless
  `SSL_CERT_FILE` names a file of them, as `cf` does with the root that
  signs Pebble's HTTPS at `https://localhost:14000/dir`.
- `PEBBLE_VA_NOSLEEP=1` saves a random wait before each validation, and
  `PEBBLE_AUTHZREUSE=0` has nearly every order validate its names again,
  where Pebble would otherwise use the valid authorizations of an account
  again half of the time, for which certforge presents nothing: the solver
  that is tried would sit idle. `PEBBLE_AUTHZREUSE=100` tries just that: an
  order for names that were validated before goes straight to its
  certificate. Pebble lists the authorizations of an order at random.
  For an order that names no profile, Pebble picks one of its two at
  random, `default`, of 90 days, or `shortlived`, of 6, so the
  configuration names one: `renew` finds a certificate due within 30
  days, `renew_before_days` by default.
- Pebble checks HTTP-01 on port 5002, not 80, and TLS-ALPN-01 on 5001, not
  443, so the solvers listen there. `docker logs certforge-ca` shows the
  validations, and
  `docker exec certforge-dns dig @127.0.0.1 _25._tcp.mail.example.com TLSA`
  what the zone has. Pebble keeps its accounts in memory, and BIND its
  changes in volumes of its own, which `docker rm -fv` removes with it:
  start again from a new directory.
- Encrypted credentials, which need `systemd-creds` with the key of a
  host, the hooks `systemd-reload` and `systemd-restart`, which need the
  system bus, and the owners of files, which need root, don't work in the
  namespace. A `command` hook and a `webroot`, served by a web server in
  the namespace, do.

## Releases

A release is a signed tag, such as `v1.240`, and a GitHub release of it
with what the Dockerfile's `dist` target builds for the platforms of
`release/publish.conf`, the archives and the `.deb` and Arch packages for
x86_64 and aarch64 Linux, and `SHA256SUMS` with its signature. There is no
container image.

- The version is the base number, the first part of the version in
  `Cargo.toml`, which stays `N.0.0`, and the build number, the count of
  commits: `1.240`. The base number goes up when a host can't upgrade
  without changing its setup, as [Upgrading](doc/upgrading.md) says. A build
  gets the version as `CERTFORGE_VERSION`, and without it certforge reports
  the version in `Cargo.toml`. `main` stays linear, and a commit that a
  release tag reaches is never rewritten.
- `release/publish.sh` releases `main` once CI has passed on it. It drafts
  the notes from the commits since the last release and opens them in
  `$EDITOR`, builds everything in Docker, signs the tag, whose message is
  the notes, and `SHA256SUMS`, then pushes the tag and creates the GitHub
  release. A run that stops after the tag picks up from it. There is no
  changelog file: the tags and the releases hold the notes.
- CI builds the release too, with `release/publish.sh --out`, and
  publishes nothing: for amd64 alone on a pull request, and for every
  platform of `release/publish.conf` on `main`. A release build that broke,
  such as a base image, nFPM or the cross build for arm64, shows there
  before a release. CI emulates no other platform, so the Dockerfile has to
  cross-compile for every platform but amd64. The script waits for the
  workflow by its file name, `ci.yml`.
- The script takes the name from `Cargo.toml`, which makes the build
  arguments `CERTFORGE_VERSION` and `CERTFORGE_REVISION`, the second of
  which the Dockerfile leaves unused, and the platforms to build for from
  `release/publish.conf`. That file names no image, so the script refuses
  `--image` and `CERTFORGE_IMAGE`.
- It needs `gh` signed in, `jq`, `gpg` with the key that signs the tag, and
  a buildx builder that builds for several platforms at once:
  `docker buildx create --name <builder> --driver docker-container`, then
  `--builder <builder>`. `--out DIR` builds a release into a directory and
  publishes nothing.

The `.deb` has maintainer scripts in `release/deb/`: a first install
leaves `certforge.timer` disabled, since the configuration needs filling in
first, an upgrade keeps the timer enabled or disabled as it was, and
neither ever starts or stops `certforge.service`, so that a renewal in
progress finishes. Removing the package stops the timer. The Arch package
has no scripts and leaves the timer disabled too. Both packages install
`/etc/certforge/config.toml` as a configuration file, which an upgrade
doesn't replace once it is edited.

## Deployment details

certforge is public, and anyone runs it on their own infrastructure.
Nothing from a real deployment may appear in code, tests, examples, docs,
comments or commit messages: no hostnames, domains, addresses, account or
organization names, internal tools or private issue trackers. Use the
domains reserved for examples, such as `example.com`, and made-up names
instead.

The names below are the exception: they are the project's own and public
on purpose. Only the names listed are public: another host of the same
domain, or another repository of the same account, is not.

- `Roman Kivalin <roman@kivalin.dev>`, the maintainer, in the metadata of the
  packages and in `LICENSE`.
- `rkivalin`, the maintainer's account on GitHub, and its repository
  `github.com/rkivalin/certforge`, with the releases and the files of
  certforge.
- `https://github.com/rkivalin.gpg`, the keys that sign the releases.
- `kivalin.dev`, the site of the project, which shows its docs.

Let's Encrypt's `acme-v02.api.letsencrypt.org`, whose directory
`directory_url` defaults to, its staging environment,
`acme-staging-v02.api.letsencrypt.org`, and its pages on
`letsencrypt.org` that the docs link to are named as the public services
that they are, and the try-out names the images that Pebble and BIND
publish, not a deployment. Everything else uses `example.com` and names
under it, such as `mail.example.com` and `ns1.example.com`, `example.org`
and `example.net` where more domains are needed, addresses of the ranges
reserved for documentation, such as `192.0.2.53`, `203.0.113.1` and
`2001:db8::1`, the TSIG key `certforge.` and made-up certificate names
such as `mail`. The local try-out above uses `localhost` and `127.0.0.1`.

## Code

- Rust edition 2024 with the default `rustfmt` style. `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings` and `cargo test` pass before
  a commit.
- Shell code, in scripts, the Dockerfile and CI steps alike, prints with
  `printf`, not `echo`, whose handling of backslashes and of a first
  argument such as `-n` differs between shells.
- Where code exists only because of another program, such as a client that
  depends on it, name that program in a comment.
- Avoid other code comments unless absolutely necessary.
- Prefer documentation comments on public functions, types and constants.
  They describe the current state only (no history) and what the item does
  and how to use it, not how it is implemented.
- Use American English in names, comments, docs and commit messages:
  `authorization`, `serialize`, `behavior`.
- Show sizes in SI units: 1 kB = 1000 bytes, 1 MB = 1000000 bytes. Write a
  power of 1024 with a binary prefix, as in `16MiB`, and never label it kB,
  MB or GB.
- RFC 8555 defines ACME, with RFC 8737 for TLS-ALPN-01, RFC 2136 and
  RFC 8945 the dynamic updates and their TSIG signatures, and RFC 6698,
  RFC 7671 and RFC 7672 the TLSA records of DANE.
- A message that `doc/troubleshooting.md` quotes, an error or a line of the
  log, is part of the docs: a change of its words changes the table that
  quotes it.

## Documentation

`doc/` is for an operator who installs, configures, runs and upgrades
certforge, and who scans a page for what they need. These rules are for the
text that a change adds or touches:

- A sentence stays if it helps a typical operator to do or to decide
  something. What nobody acts on is left out, however true it is: how the
  code works, what an RFC says, or what a message says by itself.
- A fact is told in one place, and another page has a link to it, with a
  few words at most.
- What only a few need, such as an unusual setup, an exact limit, a format
  or a rare failure, goes under a heading `## Advanced` at the end of its
  page, before "Known problems" if the page has it, each topic below it
  with a heading of level 3. There is no page for advanced topics alone.
- What the tests of [The reference](#the-reference) look for in a page
  stays there, and every setting keeps its one heading in
  `doc/configuration.md`, in its section, however rare it is, with what it
  does, its default and its form. What holds for all settings, such as that
  `config-check` refuses a wrong value, goes into the introduction of the
  page, once.
- `doc/troubleshooting.md` has an error only if its message doesn't say
  what is wrong and what to do.
- "What each upgrade asks" in `doc/upgrading.md` lists only what someone
  has to act on, each in two or three sentences: who has to act, what they
  do, and how they see that it is done. A change that asks nothing isn't in
  it.
- A change gets new text only where the docs would be wrong without it, or
  would lack what a typical operator needs. The fix of an edge case rarely
  does.
- A detail that these rules leave out isn't missing, and a review doesn't
  ask for it.

## Commits

Conventional commits: `type(scope): summary`, e.g.
`feat(cli): print the version with --version`,
`build: cross-compile the release for arm64`.

- `type` is one of `feat`, `fix`, `docs`, `refactor`, `perf`, `test`,
  `build`, `ci`, `chore`.
- `scope` is the area touched, such as a module. Reuse the scopes already
  in `git log`, and leave the scope out when a change spans several.
- The summary is imperative, starts in lower case, has no final period and
  keeps the whole line within 72 characters. It says what the commit does,
  not how.
- A change that an operator has to act on when upgrading, such as a
  setting, an argument or a metric that is renamed, has a `!` after its
  type and scope: `build!: require glibc 2.34 or later`. A
  `BREAKING CHANGE:` footer may say what to do. `doc/upgrading.md` lists it,
  and so do the notes of the next release, under Upgrading, if a typical
  installation has to act on it.
- Add a brief body only for what would be hard to understand from the diff.
  It doesn't retell the diff or the history of the change.
- No `Co-Authored-By` or other attribution footer.

certforge's scopes are the modules of `src/`, such as `config`, `renew`,
`acme`, `dns`, `dane`, `solver` or `hooks`:
`test(config): use the example domains in the zone tests`,
`fix(solver): fail when an HTTP-01 solver binds no address`, and, for a
change that an operator acts on,
`feat(config)!: refuse a setting that certforge doesn't know`.
