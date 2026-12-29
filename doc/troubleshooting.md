# Troubleshooting

certforge logs to its standard error, which is the journal for its service,
and the terminal when it runs from one:

```sh
journalctl -u certforge
journalctl -u certforge -p err
```

`-p err` shows the errors alone. A renewal that fails is logged as
`certificate renewal failed`, with the name of the certificate and, after
`error=`, why. The run goes on, and ends with an `Error:` that names all that
failed. A run that can't go on, as when it can't reach the CA, ends at once
with an `Error:` that says why ([When a renewal
fails](production.md#when-a-renewal-fails)). To see each step of a renewal,
issue the certificate by hand with `--verbose`:

```sh
sudo certforge --verbose issue --name mail
```

This page has the errors whose message alone doesn't say what to do, with
`…` for what differs from one error to the next.

## The configuration

These follow `Error: config error:`, from `config-check` and from every other
command.

| The error says | What to do |
| -------------- | ---------- |
| `data did not match any variant of untagged enum OneOrMany` | A [`listen`](configuration.md#solvernamelisten) needs an address with its port, as `"[::]:80"`. |
| ``unknown field `…` `` | The setting is misspelled, or belongs to another table. The settings of a solver and of a hook depend on their `type`. A [`default_solver`](configuration.md#default_solver) goes above the first table. |
| `certificate …: domain '…' does not match any zone in dns.… ([…])`, `certificate …: DANE name '…' does not match any zone in dns.… ([…])` | The name falls in no zone of its DNS client. Add the zone to [`zones`](configuration.md#dnsnamezones), or name the DNS client that has it. |
| `certificate …: DNS-01 solver cannot be used with IP address …` | An address needs HTTP-01 or TLS-ALPN-01 ([Certificates for IP addresses](challenges.md#certificates-for-ip-addresses)). |
| `certificate …: invalid key_mode '…'`, `… invalid cert_mode '…'` | A mode is an octal number in a string, as `"0640"`. |

## Issuing a certificate

These are logged as the `error` of `certificate renewal failed`, or follow
the `Error:` that ends the run.

| The error says | What it means and what to do |
| -------------- | ---------------------------- |
| `ACME error: the CA refused the dns-01 challenge for …: …`, and the same for `http-01` and `tls-alpn-01` | The CA checked the challenge for that name, and it failed, for the reason after the name. What usually lies behind it is [below](#a-challenge-that-the-ca-refuses). |
| `ACME error: the CA refused the order: …` | The CA refused the order itself, for the reason that follows. Usually the challenges passed, and the CA then didn't issue the certificate. |
| `ACME error: order became invalid`, `… order still pending after max retries`, `… the authorization for … is invalid`, `… is expired` and the like | The order can't be used any more, or the CA took more than a minute to check the challenges. The next run makes another order. |
| `ACME error: no http-01 challenge for *.example.com` | The CA doesn't offer that challenge for that domain: a wildcard needs DNS-01, and an address HTTP-01 or TLS-ALPN-01 ([Challenges](challenges.md)). |
| `ACME error: API error: … (urn:ietf:params:acme:error:rateLimited)` | A [rate limit](#rate-limits) of the CA. |
| `ACME error: client error (Connect): invalid peer certificate: UnknownIssuer` | The system doesn't trust the certificate of the CA's own server at [`directory_url`](configuration.md#acmedirectory_url). For a private CA, add its root certificate to those that the system trusts, or name it in [`SSL_CERT_FILE`](configuration.md#the-environment). |
| `solver error: HTTP-01 failed to bind any address: …`, `… TLS-ALPN-01 failed to bind any address: …` | `Address already in use` is another program on the port, such as a web server: use a [`webroot`](challenges.md#a-web-servers-directory), or have the proxy pass the challenges on to another port ([Behind a proxy](challenges.md#behind-a-proxy)). |
| `… to support truncated HMACs with TSIG` | The DNS server refused the TSIG signature: the name, the secret or the algorithm of the key differs from the server's, which BIND logs as `tsig verify failure`. The message speaks of truncated HMACs whatever the cause. |
| `… update REFUSED by server (check TSIG key name, secret, and update-policy/allow-update in zone config)` | The server took the key, but its policy doesn't let the key change that name and type ([Dynamic updates and their keys](challenges.md#dynamic-updates-and-their-keys)). |
| `… server is not authoritative for this zone (NOTAUTH)` | The server isn't the primary of the zone that certforge sent the update to: check [`server`](configuration.md#dnsnameserver) and [`zone`](configuration.md#dnsnamezone). |
| `DNS update failed: TCP connection failed: …`, `… request timed out` | The server doesn't answer on TCP at its [`port`](configuration.md#dnsnameport). |
| `credential … not found at …` | The file of a TSIG secret isn't there. certforge makes the files of the account and of the keys, but not this one. |
| `failed to load the ACME account from …`, `… the private key from …`, `… the TSIG key from …` | The file is there, but can't be used ([An account or a key that doesn't load](#an-account-or-a-key-that-doesnt-load)). |
| `certificate error: failed to write certificate to …`, `key error: failed to write key to …` | The path can't be written, as under `/home`, which the service can't reach ([Files and permissions](production.md#files-and-permissions)), or on a full disk. The certificate and the key are as they were. `Device or resource busy` is a file that is a mount of its own: mount its directory instead. |

### A challenge that the CA refuses

- **DNS-01**: the TXT record wasn't on the server that the CA asked. The
  other servers of the zone may need more than
  [`propagation_delay`](configuration.md#solvernamepropagation_delay); the
  name may be delegated to another zone than the one that certforge
  updated; or the chain of DNSSEC to it may be broken. When the CA checked
  the same name a moment before, wait a minute and try again ([An old answer
  in the CA's cache](#an-old-answer-in-the-cas-cache)).
- **HTTP-01**: the CA didn't reach certforge's answer on port 80 of every
  address of the name. A firewall, an `AAAA` record that points at another
  host, a web server that doesn't serve the [`webroot`](configuration.md#solvernamewebroot),
  or a solver that could bind only some of its addresses, and logs a warning
  for the others.
- **TLS-ALPN-01**: the CA didn't reach certforge's answer on port 443 of
  every address of the name. The causes are those of HTTP-01, or a proxy on
  port 443 that answers the connection itself rather than pass it on
  ([Behind a proxy](challenges.md#behind-a-proxy)).

## An account or a key that doesn't load

certforge makes a new account or a new key only when there is no file of
one. A file that it can't use stays as it is, and stops the whole run for
the account, once a certificate is due, or the renewal of the certificate
for a key. The message names the file and, after it, the cause:

| The cause | What it means |
| --------- | ------------- |
| `systemd-creds decrypt failed: …` | The credential was encrypted on another host, or under another file name, or the TPM2 chip that it needs doesn't answer ([Encrypted credentials](production.md#encrypted-credentials)). |
| `ACME error: client error (Connect): …` | The file is fine, but certforge got no connection to the CA of the account, for the reason that follows. The next run tries again. |
| `key error: invalid ECDSA P-256 key: …`, `… invalid RSA 2048 key: …` and the like | The file isn't a private key in PKCS #8 of a [type](configuration.md#certificatekey_type) that certforge can use: an RSA key of another size, such as 3072 bits, isn't either. |

For a file that is broken for good, there are two ways out:

- Restore the file from a [backup](production.md#backups). Nothing else
  changes.
- Remove the file. The next run that needs an account registers a new one,
  which matters to a CAA record that names the URL of the old one in
  `accounturi`. For a key, run `sudo certforge issue --name mail` right
  away: the timer makes a new key only once the certificate is due.

  With DANE, clients refuse the certificate with the new key until the
  [`ttl`](configuration.md#certificatedanettl) of the old TLSA records has
  passed ([Renewals](dane.md#renewals)). Where that matters, remove the TLSA
  records and wait their TTL before you remove the key.

## Hooks

| The error says | What it means and what to do |
| -------------- | ---------------------------- |
| `hook systemd-reload(…) failed: GetUnit failed: …` | systemd doesn't have the unit loaded: a misspelled name, or a service that isn't installed. |
| `hook command(…) failed: failed to execute: …` | The program can't be run: give its full path. |

The next run doesn't try the hook again: reload the service by hand.
`skipping reload: unit is not active` is no error: a hook leaves a stopped
service stopped.

## DANE

`failed to publish DANE TLSA records` follows a renewal whose records
couldn't be published, with a DNS error from the table above. The
certificate is renewed all the same, and the next run doesn't try the
records again, so publish them once the cause is fixed:

```sh
sudo certforge dane-publish --name mail
```

`dane-check` says what the server has ([Checking the
records](dane.md#checking-the-records)).

## Rate limits

A CA limits how many certificates and validations an account and a domain
may have, as Let's Encrypt does with its [rate
limits](https://letsencrypt.org/docs/rate-limits/). A refused request says
`rateLimited` and, in its words, when to try again.

- `issue` and `renew --force` order a new certificate each time, whether or
  not one is due. A few in a row for the same names reach the limit on
  duplicate certificates, which lasts a week.
- Try a new configuration against the [staging
  environment](#the-staging-environment) first.

## The staging environment

Let's Encrypt has a [staging
environment](https://letsencrypt.org/docs/staging-environment/) with much
higher limits, and certificates that no client trusts. Its directory is
`https://acme-staging-v02.api.letsencrypt.org/directory`.

- Give it an [`account_key_path`](configuration.md#acmeaccount_key_path) of
  its own: with `directory_url` changed alone, certforge goes on using the
  account, and the environment, of the file ([The ACME
  account](install.md#the-acme-account)).
- A certificate from staging looks to `renew` like any other, and isn't
  replaced until it is due. After a move to production,
  `sudo certforge issue --name mail` replaces it at once, with the same
  key.
- Hooks run after a staging certificate too, and the TLSA records of DANE
  are published for it. With the default `3 1 1` records, those stay valid
  for the production certificate, which has the same key.

## Advanced

### An old answer in the CA's cache

When the CA checked the same name a moment before, for another order, such
as one for the same certificate from another host or a run repeated at once,
it may answer from the cache of its resolver. Users of Let's Encrypt report
this as an `Incorrect TXT record` with the value of the other order. The
record that certforge publishes has a TTL of 60 seconds, so a minute's wait
before the next try is enough. After a check that found no record at all,
the resolver keeps that answer for the negative TTL of the zone, which is
often longer: the lower of the TTL of the zone's SOA record and the last
field of that record.
