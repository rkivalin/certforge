# Troubleshooting

certforge logs to its standard error, which is the journal for its service,
and the terminal when it runs from one:

```sh
journalctl -u certforge
journalctl -u certforge -p err
```

In the journal, each entry has the priority of its level, which `-p`
selects by: `err` for `error`, `warning` for `warn`, `info`, and `debug`
for `debug` and `trace`. `-p warning` shows the warnings and the errors. The
entry holds neither the level nor a time of its own, as the journal keeps
both:

```
certforge::renew: certificate renewal failed name=mail error=ACME error: API error: too many certificates (urn:ietf:params:acme:error:rateLimited)
```

A message of several lines is an entry for each line, all with the same
priority. The `Error: …` that a run ends with, when it can't start or when
something in it failed, has the priority `err` too. Anywhere else, such as
on a terminal or in a file, a line of the log starts with the time and the
level instead:

```
2026-01-15T03:12:45.608277Z ERROR certforge::renew: certificate renewal failed name=mail error=ACME error: API error: too many certificates (urn:ietf:params:acme:error:rateLimited)
```

A renewal that fails is logged at `error` as `certificate renewal failed`,
with the name of the certificate and, after `error=`, why. The run then goes
on, and ends with an `Error:` that names all that failed, such as `2 failed:
the renewal of mail, the hook reload-nginx`, and the status 1 ([When a
renewal fails](production.md#when-a-renewal-fails)). To see each step of a
renewal, issue the certificate by hand with `--verbose`:

```sh
sudo certforge --verbose issue --name mail
```

## The configuration

`config-check`, and every other command, refuses a configuration that it
can't use, and says why after `Error: config error:`. It logs a warning,
and goes on, for a DNS client, a solver or a named hook that nothing
refers to ([Configuration](configuration.md)).

| The error says | What to do |
| -------------- | ---------- |
| `failed to read config file …` | The file that `--config` names, `/etc/certforge/config.toml` by default, is missing or can't be read. |
| `failed to parse config: TOML parse error at line …` | The line that it shows isn't TOML, misses a required setting (``missing field `contact` ``), or has a value that the setting doesn't take (``unknown variant `ecdsa-p521`, expected one of …``). `data did not match any variant of untagged enum OneOrMany` is a [`listen`](configuration.md#solvernamelisten) without its port. |
| ``… unknown field `…`, expected one of …`` | A key that the table at that line doesn't have: a misspelled one, or one that belongs to another table. The settings of a solver and of a hook depend on their `type`. ``unknown field `default_solver` `` below `[acme]` is a `default_solver` that belongs above the first table. |
| `… not found in [solver.*]`, `… not found in [dns.*]`, `… not found in [[hook]]` | A name that refers to a solver, a DNS client or a named hook that the configuration doesn't define. |
| `certificate …: no solver configured for domain '…' (set solver, solvers, or default_solver)` | The certificate names no solver, and there is no `default_solver`. |
| `certificate …: domain '…' does not match any zone in dns.… ([…])` | The DNS client of the domain's DNS-01 solver has no zone that `_acme-challenge.` and the domain falls in ([`zones`](configuration.md#dnsnamezones)). |
| `certificate …: DANE name '…' does not match any zone in dns.… ([…])` | The same for a TLSA name of a DANE block. |
| `certificate …: certforge can't publish a DANE record of the authority's certificate, which usage '…' names (use 'ee' or 'pkix-ee')` | The [`usage`](configuration.md#certificatedaneusage) of a DANE block is `ta` or `pkix-ta`: `ee`, the default, is the one for mail. |
| `certificate …: DNS-01 solver cannot be used with IP address …` | An address needs HTTP-01 or TLS-ALPN-01 ([Certificates for IP addresses](challenges.md#certificates-for-ip-addresses)). |
| `certificate …: solvers length (…) must match domains length (…)` | `solvers` needs one entry for each domain. |
| `certificate …: invalid key_mode '…'`, `… invalid cert_mode '…'` | A mode is an octal number in a string, as `"0640"`. |
| `acme: either account_key_credential or account_key_path must be set` | The account needs a file. So do a TSIG secret (`dns.…: either tsig_key_credential or tsig_key_path must be set`) and the key of a certificate (`certificate …: either key_credential or key_path must be set`). |

A command with `--name` also refuses a name that the configuration doesn't
have, and does nothing: `Error: no certificate is named 'mial': the
configuration has mail, www`. The name is the
[`name`](configuration.md#certificatename) of a `[[certificate]]`, not one of
its `domains`.

## Issuing a certificate

These are logged as the `error` of `certificate renewal failed`.

| The error says | What it means |
| -------------- | ------------- |
| `ACME error: the CA refused the dns-01 challenge for …: …`, `… the http-01 challenge for …: …`, `… the tls-alpn-01 challenge for …: …` | The CA checked the challenge for that name and it failed, for the reason after the name, in the CA's words. What usually lies behind it is below. When several names failed, each follows with its own reason. |
| `ACME error: the CA refused the challenge for …: no reason given` | The CA refused to validate that name, and gave no reason for any of its challenges. |
| `ACME error: the CA refused the order: …` | The CA refused the order itself, for the reason that follows, in its words. Usually the challenges passed, and the CA then didn't issue the certificate. `; the order: …` can also follow the reasons of challenges that failed. |
| `ACME error: order became invalid` | The order can't be used any more, and the CA named neither a challenge that failed nor a reason of the order, as for an order that expired. The next run makes another. When certforge couldn't read the reason from the CA, it logs `failed to read an authorization of the invalid order`, a warning, before. |
| `ACME error: order still pending after max retries` | The CA hadn't finished checking the challenges after about a minute. The next run tries again. |
| `ACME error: no Http01 challenge for *.example.com` | The CA doesn't offer that challenge for that domain: a wildcard needs DNS-01, and an address HTTP-01 or TLS-ALPN-01 ([Challenges](challenges.md)). |
| `ACME error: the authorization for … is invalid`, `… is expired` and the like | The CA answered a new order with an authorization that can't be used any more. The next run makes another order. |
| `ACME error: the CA asks to validate …, which isn't among the domains` | The order that the CA made has a name that the certificate doesn't: a fault of the CA. |
| `ACME error: API error: … (urn:ietf:params:acme:error:rateLimited)` | A [rate limit](#rate-limits) of the CA. Other kinds of error after `API error:` are the CA's refusals, which its words explain. |
| `ACME error: HTTP request failure: …` | The CA can't be reached at [`directory_url`](configuration.md#acmedirectory_url). |
| `solver error: HTTP-01 failed to bind any address: …`, `… TLS-ALPN-01 failed to bind any address: …` | The solver can listen on none of its [`listen`](configuration.md#solvernamelisten) addresses, for the reason after each. `Address already in use` is another program on the port, such as a web server: use a [`webroot`](challenges.md#a-web-servers-directory), or have a proxy pass the challenges on to another port ([A server of its own](challenges.md#a-server-of-its-own)). The CA wasn't asked to check a challenge. |
| `… to support truncated HMACs with TSIG` | The DNS server refused the TSIG signature: the name, the secret or the algorithm of the key differs from the server's, which BIND logs as `tsig verify failure`. The message speaks of truncated HMACs whatever the cause. |
| `… update REFUSED by server (check TSIG key name, secret, and update-policy/allow-update in zone config)` | The server took the key, but its policy doesn't let the key change that name and type ([Dynamic updates and their keys](challenges.md#dynamic-updates-and-their-keys)). |
| `… server is not authoritative for this zone (NOTAUTH)` | The server isn't the primary of the zone that certforge sent the update to: check [`server`](configuration.md#dnsnameserver) and [`zone`](configuration.md#dnsnamezone). |
| `DNS update failed: failed to resolve DNS server …` | The name of the server doesn't resolve. |
| `DNS update failed: TCP connection failed: …`, `… request timed out` | The server doesn't answer on TCP at its [`port`](configuration.md#dnsnameport). |
| `credential … not found at …` | The file of a TSIG secret is missing. A missing account or key file is no error: certforge makes a new one. |
| `failed to load the ACME account from …`, `… the private key from …`, `… the TSIG key from …` | The file is there, but can't be read, decrypted or used, for the reason that follows ([An account or a key that doesn't load](#an-account-or-a-key-that-doesnt-load)). |
| `config error: user '…' not found`, `… group '…' not found` | A user or a group of [`key_owner`](configuration.md#certificatekey_owner) and its siblings that the system doesn't have. Nothing is ordered or written: fix the name, and the next run renews the certificate. |
| `certificate error: failed to write certificate to …`, `key error: failed to write key to …` | The path can't be written, as under `/home`, which the service can't reach ([Files and permissions](production.md#files-and-permissions)), or on a full disk. The certificate and the key are as they were. `Device or resource busy` is a file that is a mount of its own: mount its directory instead ([How the files are written](production.md#how-the-files-are-written)). |

When the CA refuses a challenge, start from its reason, which follows the
name. It is the CA's own words, which say what it found or couldn't reach,
and then the type of the error in parentheses, or one of the two alone when
the CA gives only that. What usually lies behind it depends on the challenge:

- **DNS-01**: the TXT record wasn't on the server that the CA asked. The
  other servers of the zone may need more than
  [`propagation_delay`](configuration.md#solvernamepropagation_delay); the
  name may be delegated to another zone than the one that certforge
  updated; or the chain of DNSSEC to it may be broken. Or the record was
  there, and the CA went by an old answer: when it checked the same name a
  moment before, for another order, such as one for the same certificate
  from another host or a run repeated at once, it may answer from the cache
  of its resolver. Users of Let's Encrypt report this as an `Incorrect TXT
  record` with the value of the other order. A resolver keeps a record no
  longer than its TTL, 60 seconds for the one that certforge publishes, so
  a minute's wait before the next try is enough then. After a check that
  found no record at all, it keeps the answer that there is none, for the
  negative TTL of the zone, which is often longer than a minute: the lower
  of the TTL of the zone's SOA record and the last field of that record.
- **HTTP-01**: the CA didn't reach certforge's answer on port 80 of every
  address of the name. A firewall, an `AAAA` record that points at another
  host, a web server that doesn't serve the [`webroot`](configuration.md#solvernamewebroot),
  or a solver that could bind only some of its addresses, and not the one
  that the CA reached: it logs `failed to bind address`, a warning, for each
  that it couldn't.
- **TLS-ALPN-01**: the CA didn't reach certforge's answer on port 443 of
  every address of the name. The causes are those of HTTP-01, or a proxy on
  port 443 that answers the connection itself rather than pass it on
  ([TLS-ALPN-01](challenges.md#tls-alpn-01)).

## An account or a key that doesn't load

certforge makes a new account or a new key only when there is no file of
one. When there is a file that it can't use, it leaves it as it is and
stops: the whole run for the account, printed as the `Error:` that ends it
once a certificate is due, and the certificate for a key, logged as
`certificate renewal failed`. The message names the file and, after it, the
cause:

| The cause | What it means |
| --------- | ------------- |
| `systemd-creds decrypt failed: …` | The credential can't be decrypted: it was encrypted on another host, or under another file name, or the TPM2 chip that it needs doesn't answer ([Encrypted credentials](production.md#encrypted-credentials)). |
| `ACME error: …` | The directory of the CA that the account belongs to can't be fetched: the network, or the CA. The file is fine, and the next run tries again. |
| `key error: invalid ECDSA P-256 key: …`, `… invalid RSA 2048 key: …` and the like | The file isn't a private key in PKCS #8 of a [type](configuration.md#certificatekey_type) that certforge can use: an RSA key of another size, such as 3072 bits, isn't either. The message names the type that the configuration asks for. |
| `Permission denied (os error 13)`, `Is a directory (os error 21)` and the like | The system can't read the file. |
| Anything else, such as `EOF while parsing …` | The file isn't an account that certforge wrote: it is empty, cut short or another file. |

A cause that passes needs nothing: the next run goes on with the same
account and key. For a file that is broken for good, there are two ways out:

- Restore the file from a [backup](production.md#backups). Nothing else
  changes.
- Remove the file, and the next run makes a new one. A new account works
  as the old one did, but has another URL at the CA, which matters to a CAA
  record that names the URL in `accounturi`. A new key changes the TLSA
  records of a certificate with [DANE](dane.md): certforge replaces them
  right after it has written the certificate, and until the
  [`ttl`](configuration.md#certificatedanettl) of the old records has
  passed, a client that still has them refuses the new certificate. Lower
  the TTL first where that matters, or remove the TLSA records and wait
  their TTL before removing the key.

  A certificate that isn't due keeps the old key in use: after removing the
  file, `sudo certforge issue --name mail` makes the new key at once.

The new key of a [key rotation](dane.md#key-rotation) in progress, in
`/var/lib/certforge/pending/`, is the exception, as no certificate has it
yet. When it doesn't load, certforge logs `can't use the pending key,
starting the key rotation over` and makes another.

## Hooks

A hook that fails is logged at `error` as `hook failed`, the others run all
the same, and the run ends with the status 1.

| The error says | What it means |
| -------------- | ------------- |
| `hook systemd-reload(…) failed: GetUnit failed: …` | systemd doesn't have the unit loaded: a misspelled name, or a service that isn't installed. |
| `hook command(…) failed: failed to execute: …` | The program can't be run: give its full path. |
| `hook command(…) failed: exited with exit status: …` | The program failed, and what it wrote to its standard error follows. |

`skipping reload: unit is not active`, at `info`, is no error: a hook
leaves a stopped service stopped.

## DANE

`failed to publish DANE TLSA records`, at `error`, follows a renewal whose
records couldn't be published, with a DNS error from the table above. The
certificate is renewed and its hooks run all the same, so publish the
records once the cause is fixed: `sudo certforge dane-publish --name mail`.
`dane-check` says what the server has ([Checking the
records](dane.md#checking-the-records)), and `Certificate not found,
cannot compute expected TLSA records` when the certificate has no file
yet.

A DNS error in `certificate renewal failed` after `pre-publishing TLSA for
key rotation` is that of a [key rotation](dane.md#key-rotation) that
couldn't add the record of its new key. The certificate and its key stay as
they are, and the next run tries again with the same new key.

## Rate limits

A CA limits how many certificates and validations an account and a domain
may have. Let's Encrypt limits, among others, the certificates for the same
set of names in a week, the certificates for the domains under one
registered domain, the new orders of an account, and the failed
validations of a name in an hour
([Rate limits](https://letsencrypt.org/docs/rate-limits/)). A refused
request says `rateLimited` and, in its words, when to try again.

- A renewal that keeps failing is tried once a day by the timer, which stays
  well inside the limits on failed validations.
- `issue` and `renew --force` order a new certificate each time, whether or
  not one is due. A few in a row for the same names reach the limit on
  duplicate certificates, which lasts a week.
- Try a new configuration against the [staging
  environment](#the-staging-environment) first.

## The staging environment

Let's Encrypt has a staging environment
([Staging environment](https://letsencrypt.org/docs/staging-environment/))
with the same API, much higher limits, and certificates that no client
trusts. Its directory is
`https://acme-staging-v02.api.letsencrypt.org/directory`.

- An account belongs to the environment that it was registered at, and
  its file says which. Give each environment an
  [`account_key_path`](configuration.md#acmeaccount_key_path) of its own:
  changing `directory_url` alone keeps using the account, and the
  environment, of the file.
- A certificate from staging looks to `renew` like any other, and isn't
  replaced until it is due. After a move to production,
  `sudo certforge issue --name mail` replaces it at once, with the same
  key.
- Hooks run after a staging certificate too, and the TLSA records of DANE
  are published for it. With the default `3 1 1` records, those stay valid
  for the production certificate, which has the same key.
