# Challenges

Before it issues a certificate, the CA has certforge prove that it controls
each of the certificate's domains: it sets a challenge for each, which
certforge answers with the solver of the domain. A CA may skip this for a
domain that passed a challenge for the same account not long ago, and
certforge then presents nothing for it. A solver,
[`[solver.<name>]`](configuration.md#solvername), answers one type of
challenge:

- **DNS-01**: a TXT record in the zone of the domain, which certforge adds
  and removes through dynamic updates of the DNS. It works for every name,
  wildcards included, and for hosts that the CA can't reach, but not for
  IP addresses.
- **HTTP-01**: a file at a URL under `/.well-known/acme-challenge/` on port
  80 of the domain, which certforge serves itself or writes into the
  directory of a web server. It works for names and IP addresses that
  point at the host, but not for wildcards.
- **TLS-ALPN-01**: a certificate of its own, served on port 443 of the
  domain to the CA, which asks for it with the ALPN protocol `acme-tls/1`.
  It works for names and IP addresses that point at the host, but not for
  wildcards.

## Choosing a solver for each domain

Each domain gets the solver that its certificate names in
[`solvers`](configuration.md#certificatesolvers), one for each domain, or
else in [`solver`](configuration.md#certificatesolver), or else
[`default_solver`](configuration.md#default_solver):

```toml
default_solver = "dns"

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

[solver.http]
type = "http-01"
listen = "[::]:80"

[[certificate]]
name = "mail"
domains = ["mail.example.com"]
key_path = "/etc/certforge/keys/mail.key"
cert_path = "/etc/certforge/certs/mail.pem"

[[certificate]]
name = "web"
domains = ["example.com", "www.example.com"]
solver = "http"
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
```

Here `mail` takes the default, DNS-01, and `web` HTTP-01. A certificate
with a wildcard and an address needs both, one for each domain, in the
order of `domains`:

```toml
[[certificate]]
name = "all"
domains = ["*.example.com", "example.com", "203.0.113.1"]
solvers = ["dns", "http", "http"]
profile = "shortlived"
renew_before_days = 3
key_path = "/etc/certforge/keys/all.key"
cert_path = "/etc/certforge/certs/all.pem"
```

## DNS-01

For the domain `mail.example.com`, the CA looks up the TXT record of
`_acme-challenge.mail.example.com`. certforge adds the value of the
challenge there through a dynamic update, with a TTL of 60 seconds and
next to any value that is there already. Once it has done so for each
domain of the certificate, it waits for
[`propagation_delay`](configuration.md#solvernamepropagation_delay), 5
seconds by default, and has the CA check. Once the CA has checked them,
whether or not they passed, it deletes the values that it added.

The CA asks any of the servers of the zone, so each of them needs the
record by the end of the delay. A primary that notifies its secondaries of
changes gets it to them within seconds. Where they take longer, raise the
delay.

The CA connects to nothing of the host for DNS-01, so it suits a host that
the internet can't reach, such as a mail server inside a network, and a
host whose ports 80 and 443 belong to something else.

### Dynamic updates and their keys

certforge sends the updates to the server of a DNS client,
[`[dns.<name>]`](configuration.md#dnsname), signed with a TSIG key. The
server is the primary of the zone, which takes updates (RFC 2136) signed
with that key for the names that certforge changes. certforge speaks no
other API of a DNS provider: for a zone at a provider without dynamic
updates, [delegate the challenge
name](#delegating-the-challenge-name) to a server that has them.

With BIND, `tsig-keygen` makes a key:

```sh
tsig-keygen -a hmac-sha256 certforge. | sudo tee /etc/bind/certforge.key
```

```text
key "certforge" {
	algorithm hmac-sha256;
	secret "…";
};
```

and `update-policy` in the zone lets the key change the names that
certforge needs, and nothing else:

```text
include "/etc/bind/certforge.key";

zone "example.com" {
    type primary;
    file "/var/lib/bind/example.com.zone";
    update-policy {
        grant certforge. name _acme-challenge.mail.example.com. TXT;
        grant certforge. name _25._tcp.mail.example.com. TLSA;
    };
};
```

The second grant is for the TLSA record of [DANE](dane.md). BIND writes
the updates to a journal next to the zone's file and into the file later,
so its directory has to be writable by BIND, and a change by hand to the
file goes between `rndc freeze example.com` and `rndc thaw example.com`.
Other servers that take dynamic updates signed with TSIG, such as Knot DNS
and PowerDNS, grant them in their own ways.

On the side of certforge, the value of `secret`, without its quotes, goes
into the file of [`tsig_key_path`](configuration.md#dnsnametsig_key_path),
or into a credential ([Encrypted
credentials](production.md#encrypted-credentials)). The name of the key and
its algorithm go into `tsig_key_name` and `tsig_algorithm`.

### Wildcards

A wildcard, `*.example.com`, takes DNS-01. Its TXT record is that of the
name without the wildcard, `_acme-challenge.example.com`, so a
certificate for `example.com` and `*.example.com` has two values there at
once, which is fine. HTTP-01 and TLS-ALPN-01 can't validate a wildcard:
`config-check` takes such a certificate, but the CA offers no such
challenge for it, and the order fails
([Troubleshooting](troubleshooting.md#issuing-a-certificate)).

### Delegating the challenge name

To keep dynamic updates out of a zone, or to validate names of a zone whose
server doesn't take them, delegate the challenge name to a zone of its own,
on a server that takes them. In the zone `example.com`:

```text
_acme-challenge.example.com.  IN NS  ns1.example.net.
```

and on `ns1.example.net`, a zone `_acme-challenge.example.com` that the key
of certforge may update. The DNS client names that zone:

```toml
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[dns.acme]
server = "ns1.example.net"
zone = "_acme-challenge.example.com"
tsig_key_path = "/etc/certforge/tsig.key"
tsig_key_name = "certforge."

[solver.dns]
type = "dns-01"
dns = "acme"

[[certificate]]
name = "web"
domains = ["example.com", "*.example.com"]
solver = "dns"
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
```

certforge writes the record at `_acme-challenge.` and the domain itself,
and doesn't follow a CNAME there, so the delegation is by NS records, with
a zone for each name that is validated: `www.example.com` would need
`_acme-challenge.www.example.com`. A DNS client that has both the zone and
the delegated one in [`zones`](configuration.md#dnsnamezones) sends the
record to the delegated one, the longer match.

If `example.com` is signed with DNSSEC, the delegated zone is either
signed too, with its DS record in `example.com`, or delegated without a DS
record, as an unsigned zone. A CA that validates DNSSEC, as Let's Encrypt
does, fails a challenge behind a broken chain.

## HTTP-01

For the domain `www.example.com`, the CA fetches
`http://www.example.com/.well-known/acme-challenge/` and a token, on port
80 of the addresses that the name has. certforge answers in one of two
ways, which a solver chooses with
[`listen`](configuration.md#solvernamelisten) or
[`webroot`](configuration.md#solvernamewebroot).

### A server of its own

With `listen`, certforge serves the challenges itself, on the addresses
that it names, and answers anything else with `404`. The server starts at
the first challenge of a run, answers for every certificate that uses the
solver, and stops when the run ends:

```toml
[solver.http]
type = "http-01"
listen = "[::]:80"
```

`[::]:80` takes IPv4 connections too, unless the system has
`net.ipv6.bindv6only` turned on. Port 80 has to be free while certforge
runs, so this suits a host without a web server on it, or one whose proxy
passes `/.well-known/acme-challenge/` on to another port:

```toml
[solver.http]
type = "http-01"
listen = ["[::]:80", "[::]:8080"]
```

certforge serves on each address that it can bind: on port 8080 behind a
running proxy, and on port 80 too on a new host whose proxy doesn't run
yet. When it can't bind any, the certificate fails before the CA checks
its challenges, with an error that says why for each address
([Troubleshooting](troubleshooting.md#issuing-a-certificate)).

### A web server's directory

With `webroot`, a web server that runs anyway serves the challenges:
certforge writes a file for each into `.well-known/acme-challenge/` under
the directory, and deletes it once the order is done.

```toml
[solver.webroot]
type = "http-01"
webroot = "/var/www/acme"
```

The web server serves that directory at port 80 of every domain of the
solver. With nginx, in the `server` for port 80:

```text
location /.well-known/acme-challenge/ {
    root /var/www/acme;
}
```

certforge writes the files with the mode `0644`, so a web server that runs
as a user of its own can read them. The directories that it creates have
the mode that the umask gives, `0755` under systemd. Run by hand with a
stricter umask, it creates directories that such a web server can't enter.

## TLS-ALPN-01

The CA connects to port 443 of the addresses of the domain, asks for the
ALPN protocol `acme-tls/1`, and expects a certificate made for the
challenge. A solver with [`listen`](configuration.md#solvernamelisten)
serves it while certforge runs, so port 443 has to be free then, or a proxy
in front passes the connections that ask for `acme-tls/1` on to it. It
needs no port 80.

```toml
[solver.tls]
type = "tls-alpn-01"
listen = "[::]:443"
```

certforge answers only a connection that asks for `acme-tls/1` and for a
name with a challenge, and refuses any other. A proxy in front passes the
TLS connection on as it is, without ending it: the CA has to see the
certificate that certforge serves.

## Certificates for IP addresses

An address in [`domains`](configuration.md#certificatedomains), IPv4 or
IPv6, is validated at the address itself: with HTTP-01, the CA fetches the
challenge from port 80 of the address, and with TLS-ALPN-01, it connects to
port 443 of the address and asks for its reverse name, such as
`1.113.0.203.in-addr.arpa`. The reverse name needs no record in the DNS.
`config-check` refuses DNS-01 for an address.

Let's Encrypt issues certificates for addresses only in its `shortlived`
profile, whose certificates last about six days, so such a certificate is
renewed when 3 days are left:

```toml
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[solver.http]
type = "http-01"
listen = "[::]:80"

[[certificate]]
name = "dns-server"
domains = ["dns.example.com", "203.0.113.1", "2001:db8::1"]
solver = "http"
profile = "shortlived"
renew_before_days = 3
key_path = "/etc/certforge/keys/dns-server.key"
cert_path = "/etc/certforge/certs/dns-server.pem"
```

The name in it is validated with HTTP-01 too, so it points at the host. A
certificate that lasts six days leaves a daily timer only a few runs to
renew it, and a timer that runs twice a day twice as many ([The systemd
units](configuration.md#the-systemd-units)).
