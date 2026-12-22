# DANE

DANE (RFC 6698, RFC 7671) lets a client check the certificate of a server
against a TLSA record in the DNS, signed with DNSSEC, rather than or as
well as against the authorities that it trusts. Mail servers use it to
secure SMTP between each other (RFC 7672). certforge publishes the TLSA
records of a certificate through dynamic updates, as it publishes the
records of DNS-01, each time it issues the certificate.

## What DNSSEC has to provide

A client trusts a TLSA record only if its zone is signed and the chain of
trust from the root to it holds: the zone has its DS record in its parent,
and so on up. certforge signs nothing and checks no signature: the server
that takes its updates signs the records that they bring, as BIND does for
a zone with a `dnssec-policy`. The clients, in turn, need a resolver that
validates DNSSEC.

A TLSA record names a port and a host: `_25._tcp.mail.example.com` is that
of SMTP on `mail.example.com`. For mail, the host is the one that the MX
record names, and its zone is the one that has to be signed.

## What is published

A DANE block of a certificate,
[`[[certificate.dane]]`](configuration.md#certificatedane), names the DNS
client that publishes the records and the names that they go to:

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

  [[certificate.dane]]
  dns = "main"
  names = ["_25._tcp.mail.example.com"]
```

Each name gets one record, with the TTL of
[`ttl`](configuration.md#certificatedanettl), 300 seconds by default. Its
data come from the certificate as certforge issued it, by the
[`usage`](configuration.md#certificatedaneusage),
[`selector`](configuration.md#certificatedaneselector) and
[`matching`](configuration.md#certificatedanematching) of the block, whose
defaults make it a `3 1 1` record: DANE-EE, the public key, its SHA-256
hash. That is the form that RFC 7672 recommends for SMTP, and the one that
the rest of this page assumes. certforge publishes no record of the
certificate of an authority, DANE-TA or PKIX-TA.

The DNS server's key needs a grant for the TLSA records of the names, as
in [Dynamic updates and their
keys](challenges.md#dynamic-updates-and-their-keys).

An update replaces every TLSA record at the name with the new one, in a
single change, so a name belongs to one block of one certificate. Servers
that share a key share a certificate, and a block lists the names of each:

```toml
  [[certificate.dane]]
  dns = "main"
  names = ["_25._tcp.mx1.example.com", "_25._tcp.mx2.example.com"]
```

A certificate can have several blocks, as for names in zones of different
DNS clients, or for records of different forms.

## When the records are published

`renew` and `issue` publish the records of a certificate right after they
have written it and its key, and before its hooks run, which reload the
services. A failure to publish is logged as an error,
`failed to publish DANE TLSA records`, and the renewal goes on: the hooks
still run, and the run ends with the status 1. A renewal that isn't due
publishes nothing.

`certforge dane-publish` publishes the records of the certificates as their
files have them, for a record that failed, or one that was changed by
other means. With `--dry-run`, it prints them as lines of a zone file
instead, for a zone that certforge doesn't update. The standard output has
these lines and nothing else ([The log](configuration.md#the-log)):

```sh
sudo certforge --dry-run dane-publish --name mail
```

```text
_25._tcp.mail.example.com. IN TLSA 3 1 1 c791e24744e79d7bbd76de84b8a7940c890b91fefca20ec1f50647f337fc266a
```

## Renewals

A record of the public key, `spki`, stays the same for as long as the key
does. certforge keeps the key of a certificate across renewals unless
[`rotate_key`](configuration.md#certificaterotate_key) is on, so a renewal
publishes the record that is there already, and nothing changes for a
client.

A record of the whole certificate, `full`, changes with each renewal, at
the moment the services get the new certificate. A client whose resolver
still has the old record refuses the new certificate until the TTL runs
out. Keep to `spki`.

## Key rotation

With `rotate_key = true`, each renewal makes a new key, and the record
changes. Published at the renewal, the new record would meet the same
problem as a `full` one. With
[`pre_publish = true`](configuration.md#certificatedanepre_publish) in a
block whose selector is `spki`, certforge publishes the record of the new
key a TTL ahead instead:

1. At the renewal, it makes the new key, keeps it in the state directory,
   adds its record next to the old one at each name of the block, and
   leaves the certificate as it is.
2. At the first run once the `ttl` of the block has passed, the largest of
   them if several blocks pre-publish, it issues the certificate with the
   new key and replaces the records with the new one alone.

Between the two, clients find both records, and the old certificate and
then the new one each match one of them. With the daily timer, the
certificate changes a day after the new record appears. Leave
`dane-publish` alone in between: it publishes the record of the certificate
on disk in place of both.

When a record can't be added, the renewal fails, and the next run tries
again with the same key, as it does when the order of the second step
fails. The copy of the new key in the state directory goes once the
certificate is issued.

## Checking the records

`certforge dane-check` asks the server of each DNS client for the TLSA
records at the names of the certificates, and compares them with the
records that the certificates on disk should have:

```text
Certificate: mail
  _25._tcp.mail.example.com: OK
```

A name says `OK` when its records include the expected one, `MISSING` when
it has none, `MISMATCH` when none of its records is the expected one, with
both, and `ERROR` when the query failed. `dane-check` exits with the status
1 unless every name is `OK`, and when the certificate has no file yet, so a
timer of its own or a monitoring system can run it.

`dane-check` asks the primary, and with the key of certforge, so it sees
what certforge wrote, but not what a client sees. From another machine,
with a resolver that validates DNSSEC, the flag `ad` in the answer of `dig`
says that the record is signed and the chain of trust holds:

```sh
dig +dnssec TLSA _25._tcp.mail.example.com
```
