use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};

/// The configuration file of certforge, in TOML: `/etc/certforge/config.toml`,
/// or the file that `--config` names. certforge reads it each time it runs, and
/// refuses it when a table has a key that certforge doesn't know.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The certificate authority and the account at it.
    pub acme: AcmeConfig,

    /// The solver of each domain whose certificate names none, by its name in
    /// `[solver.<name>]`, as in `"dns"`. Without it, every certificate needs
    /// `solver` or `solvers`. `config-check` refuses a name that no solver
    /// has, and a domain left without a solver.
    ///
    /// A TOML file has the keys of its top level before its first table, so
    /// `default_solver` goes above `[acme]`. Written below it, it is a key of
    /// `[acme]`, which certforge refuses.
    pub default_solver: Option<String>,

    /// A DNS client: a server that takes dynamic updates (RFC 2136) for some
    /// zones, and the TSIG key that signs them. DNS-01 solvers publish the TXT
    /// records of their challenges through one, and DANE blocks their TLSA
    /// records. `<name>` is how they refer to it, as `main` in `[dns.main]`.
    ///
    /// certforge sends every message to the server over TCP, signed with the
    /// key, the queries of `dane-check` included, and waits up to 10 seconds
    /// for an answer.
    #[serde(default)]
    pub dns: HashMap<String, DnsClientConfig>,

    /// A challenge solver: how the challenges of a domain are answered.
    /// `<name>` is how certificates and `default_solver` refer to it, as `dns`
    /// in `[solver.dns]`. Its other settings depend on its `type`.
    #[serde(default)]
    pub solver: HashMap<String, SolverConfig>,

    /// A named hook: an action that certificates name in their `hooks`. It
    /// runs once, after the certificates of a run have been renewed, if at
    /// least one of those that name it was. Named hooks run in the order of
    /// the file.
    #[serde(default)]
    pub hook: Vec<NamedHookConfig>,

    /// A certificate: its names, its key, the challenges that its names are
    /// validated with, and where its files go. A configuration has a
    /// `[[certificate]]` for each.
    #[serde(rename = "certificate", default)]
    pub certificates: Vec<CertificateConfig>,
}

/// The certificate authority and the account at it.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// The URL of the directory of the CA's ACME server. The default is the
    /// production environment of Let's Encrypt, and
    /// `"https://acme-staging-v02.api.letsencrypt.org/directory"` is its
    /// staging environment, for trying a configuration out.
    ///
    /// The URL counts when an account is registered. An account keeps the URL
    /// that it was registered with, which its file holds, so another URL needs
    /// a new account file too.
    #[serde(default = "default_directory_url")]
    pub directory_url: String,

    /// A file encrypted with `systemd-creds` that holds the ACME account, as
    /// `account_key_path` does. certforge encrypts it when it registers the
    /// account. One of the two is required, and with both, this one is used.
    pub account_key_credential: Option<PathBuf>,
    /// A file that holds the ACME account: its private key, the URL that the
    /// CA knows it by and the URL of the CA's directory, as JSON. certforge
    /// writes it, with the mode `0600`, when it registers the account: with
    /// `certforge account create`, or at a run that has a certificate to order
    /// and finds no file there. One of `account_key_credential` and
    /// `account_key_path` is required.
    pub account_key_path: Option<PathBuf>,

    /// How the CA may reach the holder of the account, as URLs:
    /// `["mailto:admin@example.com"]`, at least one. They are sent when the
    /// account is registered, and a change later doesn't reach the CA.
    #[cfg_attr(test, schemars(length(min = 1)))]
    pub contact: Vec<String>,
}

fn default_directory_url() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

/// A DNS client: a server that takes dynamic updates for some zones, and the
/// TSIG key that signs them, for DNS-01 solvers and DANE blocks.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DnsClientConfig {
    /// The server that takes the updates, the primary of the zones, as a host
    /// name or an address: `"ns1.example.com"`, `"192.0.2.53"`. A name is
    /// looked up through the resolver of the system at each connection, and
    /// certforge connects to the first address that it gets.
    pub server: String,

    /// The zone that the server takes updates for, as in `"example.com"`. One
    /// of `zone` and `zones` is required.
    #[serde(default)]
    pub zone: Option<String>,
    /// The zones that the server takes updates for, when there are several:
    /// `["example.com", "example.org"]`. With `zone` too, the zones of both
    /// count. A name goes to the zone that it ends in, the longest one when
    /// several match. `config-check` refuses a domain of a DNS-01 solver and a
    /// TLSA name of a DANE block that no zone of their client takes.
    #[serde(default)]
    pub zones: Option<Vec<String>>,

    /// A file encrypted with `systemd-creds` that holds the secret of the TSIG
    /// key, as `tsig_key_path` does. One of the two is required, and with
    /// both, this one is used.
    pub tsig_key_credential: Option<PathBuf>,
    /// A file that holds the secret of the TSIG key, in base64, as the line
    /// `secret` of a key that `tsig-keygen` writes has it, without the quotes,
    /// and nothing else. White space in it is left out. A file whose content
    /// isn't base64 is taken as the bytes of the secret.
    pub tsig_key_path: Option<PathBuf>,

    /// The name of the TSIG key, as the server knows it: `"certforge."`.
    pub tsig_key_name: String,
    /// The algorithm of the TSIG key, as the server has it.
    #[serde(default = "default_tsig_algorithm")]
    pub tsig_algorithm: TsigAlgorithm,
    /// The port of the server.
    #[serde(default = "default_dns_port")]
    #[cfg_attr(test, schemars(range(min = 1)))]
    pub port: u16,
    /// How certforge sends its messages to the server. It uses TCP either
    /// way, and logs a warning for `"udp"`.
    #[serde(default = "default_dns_protocol")]
    pub protocol: DnsProtocol,
}

impl DnsClientConfig {
    /// Get all configured zones.
    pub fn all_zones(&self) -> Vec<&str> {
        let mut result = Vec::new();
        if let Some(zones) = &self.zones {
            result.extend(zones.iter().map(|s| s.as_str()));
        }
        if let Some(zone) = &self.zone
            && !result.iter().any(|z| z == &zone.as_str())
        {
            result.push(zone.as_str());
        }
        result
    }

    /// Find the best matching zone for a DNS name.
    /// Matches if `name == zone` or `name` ends with `.<zone>`.
    /// Returns the longest (most specific) match.
    pub fn find_zone(&self, name: &str) -> Option<&str> {
        let name_lower = name.to_ascii_lowercase();
        let name_lower = name_lower.trim_end_matches('.');

        self.all_zones()
            .into_iter()
            .filter(|zone| {
                let zone_lower = zone.to_ascii_lowercase();
                let zone_lower = zone_lower.trim_end_matches('.');
                name_lower == zone_lower || name_lower.ends_with(&format!(".{zone_lower}"))
            })
            .max_by_key(|zone| zone.len())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum TsigAlgorithm {
    /// HMAC with SHA-256.
    HmacSha256,
    /// HMAC with SHA-384.
    HmacSha384,
    /// HMAC with SHA-512.
    HmacSha512,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    /// TCP.
    Tcp,
    /// TCP too, with a warning each time certforge connects to the server.
    Udp,
}

fn default_tsig_algorithm() -> TsigAlgorithm {
    TsigAlgorithm::HmacSha256
}

fn default_dns_port() -> u16 {
    53
}

fn default_dns_protocol() -> DnsProtocol {
    DnsProtocol::Tcp
}

fn default_propagation_delay() -> u64 {
    5
}

/// A challenge solver, of the type that its `type` names.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[cfg_attr(
    test,
    schemars(transform = crate::reference_data::describe_tag(
        "type",
        "The challenge that the solver answers."
    ))
)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum SolverConfig {
    /// DNS-01: certforge publishes a TXT record for each challenge through a
    /// DNS client, and removes it once the order is done. It is the one
    /// challenge for a wildcard.
    #[serde(rename = "dns-01")]
    Dns01 {
        /// The DNS client that publishes the TXT records of the challenges, by
        /// its name in `[dns.<name>]`: `"main"`. `config-check` refuses a name
        /// that no DNS client has.
        dns: String,
        /// How many seconds certforge waits, once it has published the TXT
        /// records of a certificate, before it has the CA check them, so that
        /// the other servers of the zone have them by then. When the domains
        /// of a certificate use several solvers, the longest delay counts.
        #[serde(default = "default_propagation_delay")]
        propagation_delay: u64,
    },
    /// HTTP-01: the CA fetches the answer to each challenge from port 80 of
    /// the domain, which certforge serves from a server of its own or writes
    /// into a web server's directory. It works for IP addresses too.
    #[serde(rename = "http-01")]
    Http01 {
        /// The address and the port that certforge serves the challenges on,
        /// over HTTP, while it runs, as `"[::]:80"`, or a list of them, as
        /// `["[::]:80", "[::]:8080"]`. An address needs its port, and the CA
        /// connects to port 80. certforge serves on each address that it can
        /// bind, and logs a warning for the others: when it can bind none, the
        /// renewal fails. One of `listen` and `webroot` is required, and not
        /// both.
        listen: Option<OneOrMany<SocketAddr>>,
        /// A directory that a web server serves at port 80 of the domains of
        /// the solver, as `"/var/www/acme"`. certforge writes a file for each
        /// challenge into `.well-known/acme-challenge/` under it, creating the
        /// directories that are missing, and deletes the file once the order
        /// is done.
        webroot: Option<PathBuf>,
    },
    /// TLS-ALPN-01: the CA connects to port 443 of the domain, where certforge
    /// answers each challenge on TLS from a server of its own. It works for IP
    /// addresses too, and not for wildcards.
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01 {
        /// The address and the port that certforge serves the challenges on,
        /// over TLS, while it runs, as `"[::]:443"`, or a list of them, as
        /// `["[::]:443", "[::]:8443"]`. An address needs its port, and the CA
        /// connects to port 443. certforge serves on each address that it can
        /// bind, and logs a warning for the others: when it can bind none, the
        /// renewal fails.
        listen: OneOrMany<SocketAddr>,
    },
}

/// A value, or a list of values.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: Clone> OneOrMany<T> {
    pub fn to_vec(&self) -> Vec<T> {
        match self {
            Self::One(v) => vec![v.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

/// A certificate, its key, how its names are validated and where its files
/// go.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// The name of the certificate in the log and in commands, as in
    /// `certforge issue --name mail`, not empty. `config-check` refuses a name
    /// used twice.
    #[cfg_attr(test, schemars(length(min = 1)))]
    pub name: String,
    /// The names and the IP addresses that the certificate is for, as in
    /// `["example.com", "www.example.com"]`, at least one. A wildcard,
    /// `"*.example.com"`, needs DNS-01, and an address, such as
    /// `"203.0.113.1"` or `"2001:db8::1"`, needs HTTP-01 or TLS-ALPN-01.
    ///
    /// Neither the order of the names, nor their case, nor the form that an
    /// IPv6 address is written in matters to certforge. When the names differ
    /// from those of the certificate in more than that, the next run renews
    /// it.
    #[cfg_attr(test, schemars(length(min = 1)))]
    pub domains: Vec<String>,

    /// The type of the key: ECDSA with one of two curves, or RSA of one of two
    /// sizes. When the type changes, the next renewal makes a new key of the
    /// new type.
    ///
    /// Most deployments want ECDSA, whose keys and signatures are smaller and
    /// cost a server less. RSA is for clients that take nothing else.
    #[serde(default = "default_key_type")]
    pub key_type: KeyType,

    /// A file encrypted with `systemd-creds` that holds the private key, as
    /// `key_path` does. One of the two is required, and with both, this one is
    /// used. A service loads it with `LoadCredentialEncrypted=`, and
    /// `key_mode`, `key_owner` and `key_group` don't apply to it.
    pub key_credential: Option<PathBuf>,
    /// A file that holds the private key, as PEM, in PKCS #8. certforge makes
    /// the key when it first issues the certificate and writes it there,
    /// creating the directory if it is missing, and keeps it at renewals
    /// unless `rotate_key` is on. A key put there beforehand is used if it is
    /// a PKCS #8 key of `key_type`, in PEM or DER. A file that holds no key
    /// that certforge can use fails the renewal, and stays as it is.
    pub key_path: Option<PathBuf>,
    /// The mode of the file of `key_path`, in octal, as in `"0640"`.
    /// `config-check` refuses what isn't an octal number.
    ///
    /// certforge sets the mode, the owner and the group of the key and of the
    /// certificate each time `renew` or `issue` runs, on the files that exist,
    /// and again when it writes them.
    #[serde(default)]
    #[cfg_attr(
        test,
        schemars(extend("default" = format!("{:04o}", crate::permissions::KEY_MODE)))
    )]
    pub key_mode: Option<String>,
    /// The user that owns the file of `key_path`, by name: `"root"`. Without
    /// it, the owner stays as it is. `config-check` doesn't look the name up:
    /// a user that the system doesn't have is logged as a warning at each run,
    /// and fails a renewal before anything is ordered or written.
    #[serde(default)]
    pub key_owner: Option<String>,
    /// The group of the file of `key_path`, by name: `"postfix"`. Without it,
    /// the group stays as it is. A group that the system doesn't have fails
    /// as a user does.
    #[serde(default)]
    pub key_group: Option<String>,

    /// The file that the certificate goes to, as PEM: the certificate, then
    /// the certificates of the CA that it chains to, as the CA sent them,
    /// which is what a service takes as its full chain. certforge creates the
    /// directory if it is missing. It reads the file to learn when the
    /// certificate expires, and renews a certificate whose file is missing or
    /// can't be read.
    pub cert_path: PathBuf,
    /// The mode of the file of `cert_path`, in octal, as in `"0640"`.
    /// `config-check` refuses what isn't an octal number.
    #[serde(default)]
    #[cfg_attr(
        test,
        schemars(extend("default" = format!("{:04o}", crate::permissions::CERT_MODE)))
    )]
    pub cert_mode: Option<String>,
    /// The user that owns the file of `cert_path`, by name. Without it, the
    /// owner stays as it is.
    #[serde(default)]
    pub cert_owner: Option<String>,
    /// The group of the file of `cert_path`, by name. Without it, the group
    /// stays as it is.
    #[serde(default)]
    pub cert_group: Option<String>,

    /// The profile of the CA that the certificate is ordered with, as in
    /// `"shortlived"`. Without it, the CA's default. A profile that the CA
    /// doesn't have fails the order. Let's Encrypt issues certificates for IP
    /// addresses only in its `shortlived` profile, whose certificates last
    /// about six days.
    pub profile: Option<String>,

    /// How many days before it expires the certificate is renewed. The days
    /// left are rounded to the nearest whole day, so `3` renews a certificate
    /// that has 3 days and 11 hours left. A run that finds the certificate in
    /// that window renews it, and if that fails, the next run tries again.
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,

    /// Whether each renewal makes a new key. `false` keeps the key once it is
    /// made, and with it the TLSA records that depend on the key alone. With a
    /// DANE block whose `pre_publish` is on, the renewal adds the record of the
    /// new key and leaves the certificate as it is, and the first run after the
    /// TTL that finds the certificate due issues it with that key.
    #[serde(default)]
    pub rotate_key: bool,

    /// The solver of every domain of the certificate, by its name in
    /// `[solver.<name>]`, as in `"dns"`. Without it or `solvers`, the domains
    /// use `default_solver`. `config-check` refuses `solver` and `solvers`
    /// together.
    pub solver: Option<String>,
    /// A solver for each domain, in the order of `domains`, for a certificate
    /// whose domains are validated in different ways: `["dns", "http"]`.
    /// `config-check` refuses a list that has more or fewer entries than
    /// `domains`.
    pub solvers: Option<Vec<String>>,

    /// A DANE block of the certificate: a TLSA record that certforge publishes
    /// at names of the DNS through a DNS client, each time it issues the
    /// certificate. A certificate can have several, as for names in zones of
    /// different DNS clients.
    #[serde(default)]
    pub dane: Vec<DaneConfig>,

    /// The named hooks that a renewal of the certificate triggers, by their
    /// names in `[[hook]]`: `["reload-postfix"]`. `config-check` refuses a
    /// name that no named hook has.
    #[serde(default)]
    pub hooks: Vec<String>,

    /// An inline hook of the certificate: it runs right after each renewal of
    /// the certificate, once its TLSA records are published. A certificate can
    /// have several, which run in the order of the file. Each is the
    /// certificate's own, so two certificates with the same inline hook run it
    /// once each.
    #[serde(default, rename = "hook")]
    pub inline_hooks: Vec<HookConfig>,
}

/// The type of the key of a certificate.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum KeyType {
    /// ECDSA with the curve P-256.
    EcdsaP256,
    /// ECDSA with the curve P-384.
    EcdsaP384,
    /// RSA of 2048 bits.
    #[serde(rename = "rsa-2048")]
    Rsa2048,
    /// RSA of 4096 bits.
    #[serde(rename = "rsa-4096")]
    Rsa4096,
}

impl KeyType {
    /// Every type.
    pub const ALL: [Self; 4] = [
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::Rsa2048,
        Self::Rsa4096,
    ];
}

impl std::fmt::Display for KeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EcdsaP256 => write!(f, "ecdsa-p256"),
            Self::EcdsaP384 => write!(f, "ecdsa-p384"),
            Self::Rsa2048 => write!(f, "rsa-2048"),
            Self::Rsa4096 => write!(f, "rsa-4096"),
        }
    }
}

fn default_key_type() -> KeyType {
    KeyType::EcdsaP256
}

fn default_renew_before_days() -> u32 {
    30
}

/// A DANE block: the TLSA record of a certificate, and the names that it is
/// published at.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DaneConfig {
    /// The DNS client that publishes the records, by its name in
    /// `[dns.<name>]`: `"main"`. `config-check` refuses a name that no DNS
    /// client has.
    pub dns: String,

    /// The certificate usage of the record. certforge computes the record from
    /// the certificate that it issued, so `config-check` refuses `"ta"`
    /// (DANE-TA, 2) and `"pkix-ta"` (PKIX-TA, 0), which name the certificate of
    /// an authority.
    #[serde(default = "default_dane_usage")]
    pub usage: DaneUsage,
    /// What the record matches.
    #[serde(default = "default_dane_selector")]
    pub selector: DaneSelector,
    /// How the record holds what it matches.
    #[serde(default = "default_dane_matching")]
    pub matching: DaneMatching,

    /// The names of the TLSA records: `_`, the port, `._tcp.` and the name
    /// that clients reach the service at, as in
    /// `["_25._tcp.mail.example.com"]`, at least one. Each name gets the same
    /// record. `config-check` refuses a name that no zone of the DNS client
    /// takes. certforge replaces every TLSA record at these names, so each
    /// name belongs to one block of one certificate.
    #[cfg_attr(test, schemars(length(min = 1)))]
    pub names: Vec<String>,

    /// The TTL of the records, in seconds. With `pre_publish`, it is also how
    /// long certforge waits between publishing the record of a new key and
    /// using the key.
    #[serde(default = "default_dane_ttl")]
    pub ttl: u32,

    /// Whether the record of a new key is published next to the old one, a
    /// TTL ahead of the renewal that brings the key in. It applies only with
    /// `rotate_key`. `config-check` refuses it with `selector = "full"`, as the
    /// record of a certificate can't be published before the certificate is
    /// issued.
    #[serde(default)]
    pub pre_publish: bool,
}

/// The certificate usage of a TLSA record.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DaneUsage {
    /// PKIX-TA, 0: the certificate of an authority that the chain of the
    /// server's certificate has, which a client also validates as usual.
    #[serde(rename = "pkix-ta")]
    #[cfg_attr(test, schemars(skip))]
    PkixTa,
    /// PKIX-EE, 1: the certificate of the server, which a client also
    /// validates as usual.
    #[serde(rename = "pkix-ee")]
    PkixEe,
    /// DANE-TA, 2: the certificate of an authority that the chain of the
    /// server's certificate has, as a trust anchor of its own.
    #[serde(rename = "ta")]
    #[cfg_attr(test, schemars(skip))]
    Ta,
    /// DANE-EE, 3: the certificate of the server, whatever its chain.
    #[serde(rename = "ee")]
    Ee,
}

impl std::fmt::Display for DaneUsage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PkixTa => write!(f, "pkix-ta"),
            Self::PkixEe => write!(f, "pkix-ee"),
            Self::Ta => write!(f, "ta"),
            Self::Ee => write!(f, "ee"),
        }
    }
}

/// What a TLSA record matches.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DaneSelector {
    /// 0: the whole certificate, which changes at each renewal.
    Full,
    /// 1: the public key, which stays as long as the key does.
    Spki,
}

impl std::fmt::Display for DaneSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => write!(f, "full"),
            Self::Spki => write!(f, "spki"),
        }
    }
}

/// How a TLSA record holds what it matches.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DaneMatching {
    /// 0: as it is.
    Full,
    /// 1: as its SHA-256 hash.
    Sha256,
    /// 2: as its SHA-512 hash.
    Sha512,
}

impl std::fmt::Display for DaneMatching {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => write!(f, "full"),
            Self::Sha256 => write!(f, "sha256"),
            Self::Sha512 => write!(f, "sha512"),
        }
    }
}

fn default_dane_usage() -> DaneUsage {
    DaneUsage::Ee
}

fn default_dane_selector() -> DaneSelector {
    DaneSelector::Spki
}

fn default_dane_matching() -> DaneMatching {
    DaneMatching::Sha256
}

fn default_dane_ttl() -> u32 {
    300
}

/// A hook, of the type that its `type` names.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[cfg_attr(
    test,
    schemars(transform = crate::reference_data::describe_tag("type", "What the hook does."))
)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HookConfig {
    /// Reloads a systemd unit, if it is active.
    SystemdReload {
        /// The systemd unit to reload, as `"nginx.service"`. certforge asks
        /// systemd through D-Bus, and leaves a unit that isn't active alone,
        /// so that it doesn't start a service that was stopped.
        unit: String,
    },
    /// Restarts a systemd unit, if it is active.
    SystemdRestart {
        /// The systemd unit to restart, as `"nginx.service"`. certforge asks
        /// systemd through D-Bus, and leaves a unit that isn't active alone,
        /// so that it doesn't start a service that was stopped.
        unit: String,
    },
    /// Runs a program.
    Command {
        /// The program and its arguments, as a list, not empty:
        /// `["/usr/local/bin/deploy-cert", "--name", "mail"]`. It runs without
        /// a shell, as root, with the environment of certforge, which waits
        /// for it to exit. An exit status other than 0 is logged, with what the
        /// program wrote to its standard error.
        #[cfg_attr(test, schemars(length(min = 1)))]
        command: Vec<String>,
    },
}

/// A hook that certificates name in their `hooks`.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NamedHookConfig {
    /// The name that certificates give in `hooks`, as `"reload-postfix"`.
    /// `config-check` refuses a name used twice.
    pub name: String,
    #[serde(flatten)]
    pub hook: HookConfig,
}

/// Parse an octal mode string (e.g., "0640") to a u32.
pub fn parse_mode(s: &str) -> Result<u32> {
    u32::from_str_radix(s, 8).map_err(|_| {
        Error::Config(format!(
            "invalid file mode '{s}' (expected octal, e.g. \"0640\")"
        ))
    })
}

impl CertificateConfig {
    /// Resolve the solver name for the i-th domain.
    /// Priority: solvers[i] > solver > default_solver.
    pub fn solver_for_domain<'a>(
        &'a self,
        index: usize,
        default: Option<&'a str>,
    ) -> Option<&'a str> {
        if let Some(solvers) = &self.solvers {
            solvers.get(index).map(|s| s.as_str())
        } else if let Some(solver) = &self.solver {
            Some(solver.as_str())
        } else {
            default
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            Error::Config(format!(
                "failed to read config file {}: {e}",
                path.display()
            ))
        })?;
        // toml keeps the CRLF of a multi-line string, such as the script of a hook.
        let config: Config = toml::from_str(&content.replace("\r\n", "\n"))
            .map_err(|e| Error::Config(format!("failed to parse config: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// The certificate of this name, or every certificate without one. A name
    /// that no certificate has is an error.
    pub fn certificates_named(&self, name: Option<&str>) -> Result<Vec<&CertificateConfig>> {
        let Some(name) = name else {
            return Ok(self.certificates.iter().collect());
        };
        match self.certificates.iter().find(|cert| cert.name == name) {
            Some(cert) => Ok(vec![cert]),
            None => Err(Error::UnknownCertificate {
                name: name.to_owned(),
                known: self.certificates.iter().map(|c| c.name.clone()).collect(),
            }),
        }
    }

    /// Whether another certificate has its key in the same file as
    /// `certificate`, by the paths as they are written.
    pub fn shares_key(&self, certificate: &CertificateConfig) -> bool {
        let same = |one: &Option<PathBuf>, other: &Option<PathBuf>| one.is_some() && one == other;
        let mut others = self.certificates.iter();
        others.any(|other| {
            other.name != certificate.name
                && (same(&other.key_path, &certificate.key_path)
                    || same(&other.key_credential, &certificate.key_credential))
        })
    }

    /// Look up a DNS client config by name.
    pub fn dns_client(&self, name: &str) -> Result<&DnsClientConfig> {
        self.dns
            .get(name)
            .ok_or_else(|| Error::Config(format!("dns client '{name}' not found")))
    }

    /// Look up a solver config by name.
    pub fn solver_config(&self, name: &str) -> Result<&SolverConfig> {
        self.solver
            .get(name)
            .ok_or_else(|| Error::Config(format!("solver '{name}' not found")))
    }

    fn validate(&self) -> Result<()> {
        // ACME config
        if self.acme.account_key_credential.is_none() && self.acme.account_key_path.is_none() {
            return Err(Error::Config(
                "acme: either account_key_credential or account_key_path must be set".into(),
            ));
        }
        if self.acme.contact.is_empty() {
            return Err(Error::Config("acme: contact must not be empty".into()));
        }

        // Validate default_solver reference
        if let Some(default) = &self.default_solver
            && !self.solver.contains_key(default)
        {
            return Err(Error::Config(format!(
                "default_solver '{default}' not found in [solver.*]"
            )));
        }

        // Validate DNS client configs
        for (name, dns) in &self.dns {
            if dns.tsig_key_credential.is_none() && dns.tsig_key_path.is_none() {
                return Err(Error::Config(format!(
                    "dns.{name}: either tsig_key_credential or tsig_key_path must be set"
                )));
            }
            if dns.all_zones().is_empty() {
                return Err(Error::Config(format!(
                    "dns.{name}: either zone or zones must be set"
                )));
            }
        }

        // Validate named hook definitions
        {
            let mut seen = std::collections::HashSet::new();
            for named_hook in &self.hook {
                if !seen.insert(&named_hook.name) {
                    return Err(Error::Config(format!(
                        "duplicate hook name '{}'",
                        named_hook.name
                    )));
                }
                if let HookConfig::Command { command } = &named_hook.hook
                    && command.is_empty()
                {
                    return Err(Error::Config(format!(
                        "hook '{}': command hook has empty command",
                        named_hook.name
                    )));
                }
            }
        }

        // Validate solver configs
        for (name, solver) in &self.solver {
            match solver {
                SolverConfig::Dns01 { dns, .. } => {
                    if !self.dns.contains_key(dns) {
                        return Err(Error::Config(format!(
                            "solver.{name}: dns client '{dns}' not found in [dns.*]"
                        )));
                    }
                }
                SolverConfig::Http01 { listen, webroot } => {
                    if listen.is_none() && webroot.is_none() {
                        return Err(Error::Config(format!(
                            "solver.{name}: either listen or webroot must be set"
                        )));
                    }
                    if listen.is_some() && webroot.is_some() {
                        return Err(Error::Config(format!(
                            "solver.{name}: listen and webroot are mutually exclusive"
                        )));
                    }
                }
                SolverConfig::TlsAlpn01 { .. } => {}
            }
        }

        // Validate certificates
        let is_ip = |s: &str| s.parse::<std::net::IpAddr>().is_ok();
        let mut seen_cert_names = std::collections::HashSet::new();

        for cert in &self.certificates {
            if cert.name.is_empty() {
                return Err(Error::Config("certificate: name must not be empty".into()));
            }
            if !seen_cert_names.insert(&cert.name) {
                return Err(Error::Config(format!(
                    "duplicate certificate name '{}'",
                    cert.name
                )));
            }
            if cert.domains.is_empty() {
                return Err(Error::Config(format!(
                    "certificate {}: domains must not be empty",
                    cert.name
                )));
            }
            if cert.key_credential.is_none() && cert.key_path.is_none() {
                return Err(Error::Config(format!(
                    "certificate {}: either key_credential or key_path must be set",
                    cert.name
                )));
            }
            if let Some(mode) = &cert.key_mode {
                parse_mode(mode).map_err(|_| {
                    Error::Config(format!(
                        "certificate {}: invalid key_mode '{mode}'",
                        cert.name
                    ))
                })?;
            }
            if let Some(mode) = &cert.cert_mode {
                parse_mode(mode).map_err(|_| {
                    Error::Config(format!(
                        "certificate {}: invalid cert_mode '{mode}'",
                        cert.name
                    ))
                })?;
            }

            // solver and solvers are mutually exclusive
            if cert.solver.is_some() && cert.solvers.is_some() {
                return Err(Error::Config(format!(
                    "certificate {}: solver and solvers are mutually exclusive",
                    cert.name
                )));
            }

            // solvers length must match domains
            if let Some(solvers) = &cert.solvers
                && solvers.len() != cert.domains.len()
            {
                return Err(Error::Config(format!(
                    "certificate {}: solvers length ({}) must match domains length ({})",
                    cert.name,
                    solvers.len(),
                    cert.domains.len()
                )));
            }

            // Validate each domain's solver reference and check DNS-01 not used with IPs
            for (i, domain) in cert.domains.iter().enumerate() {
                let solver_name = cert.solver_for_domain(i, self.default_solver.as_deref());
                if solver_name.is_none() {
                    return Err(Error::Config(format!(
                        "certificate {}: no solver configured for domain '{domain}' (set solver, solvers, or default_solver)",
                        cert.name
                    )));
                }
                if let Some(name) = solver_name {
                    if !self.solver.contains_key(name) {
                        return Err(Error::Config(format!(
                            "certificate {}: solver '{name}' not found in [solver.*]",
                            cert.name
                        )));
                    }
                    // DNS-01 cannot be used with IP addresses
                    if is_ip(domain)
                        && matches!(self.solver.get(name), Some(SolverConfig::Dns01 { .. }))
                    {
                        return Err(Error::Config(format!(
                            "certificate {}: DNS-01 solver cannot be used with IP address {domain}",
                            cert.name
                        )));
                    }
                    // DNS-01: verify domain matches a zone in the DNS client
                    if let Some(SolverConfig::Dns01 { dns: dns_name, .. }) = self.solver.get(name)
                        && let Some(dns_config) = self.dns.get(dns_name.as_str())
                    {
                        let base = domain.strip_prefix("*.").unwrap_or(domain);
                        let challenge_name = format!("_acme-challenge.{base}");
                        if dns_config.find_zone(&challenge_name).is_none() {
                            return Err(Error::Config(format!(
                                "certificate {}: domain '{domain}' does not match any zone in dns.{dns_name} ({:?})",
                                cert.name,
                                dns_config.all_zones()
                            )));
                        }
                    }
                }
            }

            // Validate DANE blocks
            for dane in &cert.dane {
                if dane.names.is_empty() {
                    return Err(Error::Config(format!(
                        "certificate {}: dane block has empty names",
                        cert.name
                    )));
                }
                if matches!(dane.usage, DaneUsage::Ta | DaneUsage::PkixTa) {
                    return Err(Error::Config(format!(
                        "certificate {}: certforge can't publish a DANE record of the authority's certificate, which usage '{}' names (use 'ee' or 'pkix-ee')",
                        cert.name, dane.usage
                    )));
                }
                if dane.pre_publish && dane.selector == DaneSelector::Full {
                    return Err(Error::Config(format!(
                        "certificate {}: a DANE record with selector 'full' can't be published ahead of a renewal (set selector = \"spki\", or remove pre_publish)",
                        cert.name
                    )));
                }
                if !self.dns.contains_key(&dane.dns) {
                    return Err(Error::Config(format!(
                        "certificate {}: dane dns client '{}' not found in [dns.*]",
                        cert.name, dane.dns
                    )));
                }
                // Verify each DANE name matches a zone in the DNS client
                if let Some(dns_config) = self.dns.get(&dane.dns) {
                    for tlsa_name in &dane.names {
                        if dns_config.find_zone(tlsa_name).is_none() {
                            return Err(Error::Config(format!(
                                "certificate {}: DANE name '{tlsa_name}' does not match any zone in dns.{} ({:?})",
                                cert.name,
                                dane.dns,
                                dns_config.all_zones()
                            )));
                        }
                    }
                }
            }

            // Validate named hook references
            for hook_name in &cert.hooks {
                if !self.hook.iter().any(|h| h.name == *hook_name) {
                    return Err(Error::Config(format!(
                        "certificate {}: hook '{hook_name}' not found in [[hook]]",
                        cert.name
                    )));
                }
            }

            for hook in &cert.inline_hooks {
                if let HookConfig::Command { command } = hook
                    && command.is_empty()
                {
                    return Err(Error::Config(format!(
                        "certificate {}: command hook has empty command",
                        cert.name
                    )));
                }
            }
        }

        // Warn about unused definitions
        let mut referenced_dns: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut referenced_solvers: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        let mut referenced_hooks: std::collections::HashSet<&str> =
            std::collections::HashSet::new();

        // Solvers reference DNS clients
        for solver in self.solver.values() {
            if let SolverConfig::Dns01 { dns, .. } = solver {
                referenced_dns.insert(dns);
            }
        }
        // Certificates reference solvers, DNS clients (via DANE), and hooks
        for cert in &self.certificates {
            if let Some(s) = &cert.solver {
                referenced_solvers.insert(s);
            }
            if let Some(ss) = &cert.solvers {
                referenced_solvers.extend(ss.iter().map(|s| s.as_str()));
            }
            for dane in &cert.dane {
                referenced_dns.insert(&dane.dns);
            }
            for hook_name in &cert.hooks {
                referenced_hooks.insert(hook_name);
            }
        }
        if let Some(default) = &self.default_solver {
            referenced_solvers.insert(default);
        }

        for name in self.dns.keys() {
            if !referenced_dns.contains(name.as_str()) {
                tracing::warn!(
                    "dns client '{name}' is defined but not referenced by any solver or DANE block"
                );
            }
        }
        for name in self.solver.keys() {
            if !referenced_solvers.contains(name.as_str()) {
                tracing::warn!("solver '{name}' is defined but not referenced by any certificate");
            }
        }
        for named_hook in &self.hook {
            if !referenced_hooks.contains(named_hook.name.as_str()) {
                tracing::warn!(
                    "hook '{}' is defined but not referenced by any certificate",
                    named_hook.name
                );
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_key_that_it_doesnt_know_and_its_line() {
        let text = "[acme]\n\
             account_key_path = \"account.key\"\n\
             contact = [\"mailto:admin@example.com\"]\n\
             default_solver = \"dns\"\n";
        let error = toml::from_str::<Config>(text).unwrap_err().to_string();
        assert!(
            error.contains("at line 4") && error.contains("unknown field `default_solver`"),
            "{error}"
        );
    }

    #[test]
    fn loads_a_file_with_crlf_as_one_with_lf() {
        let text = "\
[acme]
account_key_path = \"account.key\"
contact = [\"mailto:admin@example.com\"]

[[hook]]
name = \"reload\"
type = \"command\"
command = [\"sh\", \"-c\", '''
systemctl reload postfix
systemctl reload nginx
''']
";
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        for text in [text.to_owned(), text.replace('\n', "\r\n")] {
            std::fs::write(&path, text).unwrap();
            let config = Config::load(&path).unwrap();
            let HookConfig::Command { command } = &config.hook[0].hook else {
                panic!("{:?} is no command", config.hook[0]);
            };
            assert_eq!(
                command[2],
                "systemctl reload postfix\nsystemctl reload nginx\n"
            );
        }
    }

    #[test]
    fn parse_full_config() {
        let toml = r#"
default_solver = "dns"

[acme]
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
account_key_credential = "/etc/credstore.encrypted/acme-account-key"
contact = ["mailto:admin@example.com"]

[dns.main]
server = "ns1.example.com"
zone = "example.com"
tsig_key_credential = "/etc/credstore.encrypted/dns-tsig-key"
tsig_key_name = "certforge-update."
tsig_algorithm = "hmac-sha256"
port = 53
protocol = "tcp"

[dns.org]
server = "ns2.example.org"
zone = "example.org"
tsig_key_credential = "/etc/credstore.encrypted/dns-tsig-org"
tsig_key_name = "certforge-org."

[solver.dns]
type = "dns-01"
dns = "main"

[solver.dns-org]
type = "dns-01"
dns = "org"

[solver.http]
type = "http-01"
listen = "[::]:80"

[[certificate]]
name = "mail"
domains = ["mail.example.com", "mail.example.org"]
key_type = "ecdsa-p256"
key_credential = "/etc/credstore.encrypted/mail-tls-key"
cert_path = "/etc/certforge/certs/mail.pem"
renew_before_days = 30
rotate_key = false
solvers = ["dns", "dns-org"]

  [[certificate.dane]]
  dns = "main"
  usage = "ee"
  selector = "spki"
  matching = "sha256"
  names = ["_25._tcp.mx1.example.com", "_25._tcp.mx2.example.com"]
  ttl = 300
  pre_publish = true

  [[certificate.hook]]
  type = "systemd-reload"
  unit = "postfix.service"

  [[certificate.hook]]
  type = "command"
  command = ["/usr/local/bin/deploy-cert.sh", "--cert", "mail"]

[[certificate]]
name = "mixed"
domains = ["example.com", "203.0.113.1"]
key_path = "/etc/certforge/keys/mixed.key"
cert_path = "/etc/certforge/certs/mixed.pem"
profile = "shortlived"
solvers = ["dns", "http"]
"#;

        let config: Config = toml::from_str(toml).unwrap();
        config.validate().unwrap();

        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.solver.len(), 3);
        assert_eq!(config.certificates.len(), 2);

        let cert = &config.certificates[0];
        assert_eq!(cert.name, "mail");
        assert_eq!(cert.domains, vec!["mail.example.com", "mail.example.org"]);
        assert_eq!(cert.solvers.as_ref().unwrap(), &vec!["dns", "dns-org"]);
        assert_eq!(cert.dane.len(), 1);
        assert_eq!(cert.dane[0].dns, "main");
        assert_eq!(cert.dane[0].usage, DaneUsage::Ee);
        assert!(cert.dane[0].pre_publish);
        assert_eq!(cert.inline_hooks.len(), 2);

        // Solver resolution
        assert_eq!(cert.solver_for_domain(0, None), Some("dns"));
        assert_eq!(cert.solver_for_domain(1, None), Some("dns-org"));

        // Mixed cert
        let mixed = &config.certificates[1];
        assert_eq!(mixed.solvers.as_ref().unwrap(), &vec!["dns", "http"]);
    }

    #[test]
    fn names_a_key_type_as_status_shows_it() {
        for name in ["ecdsa-p256", "ecdsa-p384", "rsa-2048", "rsa-4096"] {
            let key_type = KeyType::deserialize(toml::Value::from(name)).unwrap();
            assert_eq!(key_type.to_string(), name);
        }
        let error = KeyType::deserialize(toml::Value::from("rsa2048")).unwrap_err();
        assert!(
            error.to_string().starts_with(
                "unknown variant `rsa2048`, expected one of \
                 `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-4096`"
            ),
            "{error}"
        );
    }

    #[test]
    fn parse_minimal_config() {
        let toml = r#"
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[dns.default]
server = "ns1.example.com"
zone = "example.com"
tsig_key_path = "/etc/certforge/tsig.key"
tsig_key_name = "certforge."

[solver.dns]
type = "dns-01"
dns = "default"

[[certificate]]
name = "web"
domains = ["example.com"]
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
solver = "dns"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        config.validate().unwrap();
        assert_eq!(config.certificates[0].key_type, KeyType::EcdsaP256);
        assert_eq!(config.certificates[0].renew_before_days, 30);
        assert_eq!(
            config.certificates[0].solver_for_domain(0, None),
            Some("dns")
        );
    }

    #[test]
    fn default_solver_fallback() {
        let toml = r#"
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

[[certificate]]
name = "web"
domains = ["example.com"]
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        config.validate().unwrap();
        // No solver/solvers on cert — falls back to default_solver
        assert_eq!(
            config.certificates[0].solver_for_domain(0, config.default_solver.as_deref()),
            Some("dns")
        );
    }

    #[test]
    fn validation_rejects_missing_key() {
        let toml = r#"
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
name = "web"
domains = ["example.com"]
cert_path = "/etc/certforge/certs/web.pem"
solver = "dns"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("key_credential or key_path"));
    }

    #[test]
    fn validation_rejects_dns01_with_ip() {
        let toml = r#"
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
name = "ip"
domains = ["203.0.113.1"]
key_path = "/etc/certforge/keys/ip.key"
cert_path = "/etc/certforge/certs/ip.pem"
profile = "shortlived"
solver = "dns"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string()
                .contains("DNS-01 solver cannot be used with IP address")
        );
    }

    #[test]
    fn validation_rejects_solvers_length_mismatch() {
        let toml = r#"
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
name = "web"
domains = ["a.example.com", "b.example.com"]
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
solvers = ["dns"]
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("solvers length"));
    }

    #[test]
    fn zone_matching() {
        let dns = DnsClientConfig {
            server: "ns1.example.com".into(),
            zone: None,
            zones: Some(vec![
                "example.com".into(),
                "example.org".into(),
                "sub.example.com".into(),
            ]),
            tsig_key_credential: None,
            tsig_key_path: Some("/tmp/key".into()),
            tsig_key_name: "test.".into(),
            tsig_algorithm: TsigAlgorithm::HmacSha256,
            port: 53,
            protocol: DnsProtocol::Tcp,
        };

        // Basic matches
        assert_eq!(dns.find_zone("mail.example.com"), Some("example.com"));
        assert_eq!(dns.find_zone("mail.example.org"), Some("example.org"));
        assert_eq!(dns.find_zone("example.com"), Some("example.com"));

        // Longest match wins
        assert_eq!(
            dns.find_zone("host.sub.example.com"),
            Some("sub.example.com")
        );

        // DANE-style names
        assert_eq!(
            dns.find_zone("_25._tcp.mail.example.com"),
            Some("example.com")
        );
        assert_eq!(
            dns.find_zone("_443._tcp.host.sub.example.com"),
            Some("sub.example.com")
        );

        // No match
        assert_eq!(dns.find_zone("example.net"), None);

        // Case insensitive
        assert_eq!(dns.find_zone("Mail.Example.COM"), Some("example.com"));
    }

    #[test]
    fn multi_zone_config() {
        let toml = r#"
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[dns.main]
server = "ns1.example.com"
zones = ["example.com", "example.org"]
tsig_key_path = "/etc/certforge/tsig.key"
tsig_key_name = "certforge."

[solver.dns]
type = "dns-01"
dns = "main"

[[certificate]]
name = "multi"
domains = ["mail.example.com", "mail.example.org"]
key_path = "/etc/certforge/keys/multi.key"
cert_path = "/etc/certforge/certs/multi.pem"
solver = "dns"

  [[certificate.dane]]
  dns = "main"
  names = ["_25._tcp.mail.example.com", "_25._tcp.mail.example.org"]
"#;

        let config: Config = toml::from_str(toml).unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn validation_rejects_domain_without_matching_zone() {
        let toml = r#"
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
name = "bad"
domains = ["mail.example.net"]
key_path = "/etc/certforge/keys/bad.key"
cert_path = "/etc/certforge/certs/bad.pem"
solver = "dns"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("does not match any zone"));
    }

    #[test]
    fn zone_and_zones_combined() {
        let dns = DnsClientConfig {
            server: "ns1.example.com".into(),
            zone: Some("example.net".into()),
            zones: Some(vec!["example.com".into()]),
            tsig_key_credential: None,
            tsig_key_path: Some("/tmp/key".into()),
            tsig_key_name: "test.".into(),
            tsig_algorithm: TsigAlgorithm::HmacSha256,
            port: 53,
            protocol: DnsProtocol::Tcp,
        };

        assert_eq!(dns.all_zones(), vec!["example.com", "example.net"]);
        assert_eq!(dns.find_zone("host.example.net"), Some("example.net"));
        assert_eq!(dns.find_zone("host.example.com"), Some("example.com"));
    }

    #[test]
    fn finds_the_certificates_that_share_a_key_file() {
        let table = |name: &str, keys: &str| {
            format!(
                "[[certificate]]\nname = \"{name}\"\ndomains = [\"{name}.example.com\"]\n\
                 cert_path = \"{name}.pem\"\n{keys}\n"
            )
        };
        let tables = [
            table("a", "key_path = \"one\""),
            table("b", "key_path = \"one\"\nkey_credential = \"two\""),
            table("c", "key_credential = \"two\""),
            table("d", "key_credential = \"one\""),
            table("e", "key_path = \"two\""),
        ];
        let config: Config = toml::from_str(&format!(
            "[acme]\naccount_key_path = \"account.key\"\n\
             contact = [\"mailto:admin@example.com\"]\n{}",
            tables.concat()
        ))
        .unwrap();
        let shares = config
            .certificates
            .iter()
            .map(|each| config.shares_key(each));
        assert_eq!(shares.collect::<Vec<_>>(), [true, true, true, false, false]);
    }

    #[test]
    fn validation_rejects_duplicate_certificate_names() {
        let toml = r#"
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
name = "web"
domains = ["example.com"]
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
solver = "dns"

[[certificate]]
name = "web"
domains = ["www.example.com"]
key_path = "/etc/certforge/keys/web2.key"
cert_path = "/etc/certforge/certs/web2.pem"
solver = "dns"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("duplicate certificate name"));
    }

    #[test]
    fn validation_rejects_duplicate_hook_names() {
        let toml = r#"
[acme]
account_key_path = "/etc/certforge/account.key"
contact = ["mailto:admin@example.com"]

[[hook]]
name = "reload"
type = "systemd-reload"
unit = "nginx.service"

[[hook]]
name = "reload"
type = "systemd-reload"
unit = "postfix.service"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("duplicate hook name"));
    }

    #[test]
    fn validation_rejects_no_solver() {
        let toml = r#"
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
name = "web"
domains = ["example.com"]
key_path = "/etc/certforge/keys/web.key"
cert_path = "/etc/certforge/certs/web.pem"
"#;

        let config: Config = toml::from_str(toml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("no solver configured"));
    }

    fn check_dane_block(settings: &str) -> std::result::Result<(), String> {
        let config: Config = toml::from_str(&format!(
            r#"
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
{settings}
"#
        ))
        .unwrap();
        config.validate().map_err(|e| e.to_string())
    }

    #[test]
    fn validation_rejects_the_dane_usages_of_an_authority() {
        for usage in ["", r#"usage = "ee""#, r#"usage = "pkix-ee""#] {
            assert_eq!(check_dane_block(usage), Ok(()), "{usage}");
        }
        for usage in ["ta", "pkix-ta"] {
            assert_eq!(
                check_dane_block(&format!(r#"usage = "{usage}""#)),
                Err(format!(
                    "config error: certificate mail: certforge can't publish a DANE record of the \
                     authority's certificate, which usage '{usage}' names (use 'ee' or 'pkix-ee')"
                ))
            );
        }
    }

    #[test]
    fn validation_rejects_pre_publish_with_the_selector_full() {
        for settings in [
            "pre_publish = true",
            "selector = \"spki\"\npre_publish = true",
            "selector = \"full\"",
            "selector = \"full\"\npre_publish = false",
        ] {
            assert_eq!(check_dane_block(settings), Ok(()), "{settings}");
        }
        assert_eq!(
            check_dane_block("selector = \"full\"\npre_publish = true"),
            Err(
                "config error: certificate mail: a DANE record with selector 'full' can't be \
                 published ahead of a renewal (set selector = \"spki\", or remove pre_publish)"
                    .to_string()
            )
        );
    }
}
