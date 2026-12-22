//! What certforge's reference describes: the configuration file, the command
//! line, the environment that certforge reads and the pages of `doc/` that
//! explain them. [`crate::reference`] writes the reference.

use clap::CommandFactory;
use schemars::Schema;
use schemars::generate::SchemaSettings;
use schemars::transform::RecursiveTransform;
use serde_json::Value;

use crate::cli::Cli;
use crate::config::Config;
use crate::reference::{Part, Reference, Variable};

/// The section of `doc/configuration.md` on the command line.
const COMMAND_LINE: &str = "configuration.md#the-command-line";

/// The section of `doc/configuration.md` on the environment.
const ENVIRONMENT: &str = "configuration.md#the-environment";

/// certforge's reference.
pub fn reference() -> Reference {
    Reference::new("certforge")
        .configuration(schema().to_value())
        .command_line(Cli::command())
        .environment(environment())
        .guide(Part::Configuration, "configuration.md")
        .guide(Part::CommandLine, COMMAND_LINE)
        .guide(Part::Environment, ENVIRONMENT)
}

/// The variables of the environment that certforge reads, itself or through
/// the libraries that it uses.
fn environment() -> [Variable; 7] {
    [
        Variable::new(
            "RUST_LOG",
            "Which messages are logged, in place of the levels that `--verbose` gives: a level, \
             such as `debug`, or a level for each module, as in `certforge=debug`. A value that \
             certforge can't read is ignored",
        ),
        Variable::new(
            "NO_COLOR",
            "Set to anything but an empty string, turns off the colors that the log has on a terminal",
        ),
        Variable::new(
            "JOURNAL_STREAM",
            "Set by systemd to the stream that takes the output of a service to the journal. When \
             the standard error is that stream, the log has the priorities of the journal and no \
             time of its own",
        ),
        Variable::new(
            "SSL_CERT_FILE",
            "A file of certificates, in PEM, of the authorities that certforge trusts for the \
             HTTPS of the ACME server, in place of those of the system",
        ),
        Variable::new(
            "SSL_CERT_DIR",
            "Directories of certificates, separated by colons, of the authorities that certforge \
             trusts for the HTTPS of the ACME server, in place of those of the system",
        ),
        Variable::new(
            "DBUS_SYSTEM_BUS_ADDRESS",
            "The address of the system bus, through which the hooks `systemd-reload` and \
             `systemd-restart` reach systemd",
        )
        .default("unix:path=/var/run/dbus/system_bus_socket"),
        Variable::new(
            "PATH",
            "The directories that certforge finds `systemd-creds` in, and the program of a \
             `command` hook that isn't given by its path",
        ),
    ]
}

/// The JSON Schema of the configuration file, of draft 2020-12, with each
/// type in its place.
pub fn schema() -> Schema {
    let mut schema = SchemaSettings::draft2020_12()
        .with(|settings| settings.inline_subschemas = true)
        .with_transform(RecursiveTransform(tidy))
        .into_generator()
        .into_root_schema_for::<Config>();
    schema.remove("title");
    schema
}

/// Leaves `null` out of a schema, as TOML has none and a setting that is
/// optional is left out instead, with what the schema says beside a choice
/// that is left winning over what the choice says, leaves out a default that
/// is an empty list, which a list that is left out is too, and joins the
/// lines of each paragraph of its description, which come from a doc comment.
fn tidy(schema: &mut Schema) {
    let Some(schema) = schema.as_object_mut() else {
        return;
    };
    let empty = |value: &Value| value.is_null() || value.as_array().is_some_and(Vec::is_empty);
    if schema.get("default").is_some_and(empty) {
        schema.remove("default");
    }
    if let Some(Value::Array(types)) = schema.get_mut("type") {
        types.retain(|kind| kind != "null");
        if let [kind] = types.as_mut_slice() {
            let kind = kind.take();
            schema.insert("type".to_owned(), kind);
        }
    }
    if let Some(Value::Array(choices)) = schema.get_mut("anyOf") {
        choices.retain(|choice| choice.get("type").is_none_or(|kind| kind != "null"));
        if let [choice] = choices.as_mut_slice() {
            let Value::Object(choice) = choice.take() else {
                return;
            };
            schema.remove("anyOf");
            for (key, value) in choice {
                schema.entry(key).or_insert(value);
            }
        }
    }
    if let Some(Value::String(description)) = schema.get_mut("description") {
        let paragraphs: Vec<String> = description
            .split("\n\n")
            .map(|paragraph| paragraph.split('\n').collect::<Vec<_>>().join(" "))
            .collect();
        *description = paragraphs.join("\n\n");
    }
}

/// A transform of the schema of an enum that serde tags with `tag`, which
/// gives the tag of each of its variants the description `description`.
pub fn describe_tag(tag: &'static str, description: &'static str) -> impl FnMut(&mut Schema) {
    move |schema| {
        let variants = schema.get_mut("oneOf").and_then(Value::as_array_mut);
        for variant in variants.into_iter().flatten() {
            let property = variant.pointer_mut(&format!("/properties/{tag}"));
            if let Some(Value::Object(property)) = property {
                property.insert("description".to_owned(), description.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::{Map, json};

    use super::*;
    use crate::config::KeyType;
    use crate::keys::CertKeyPair;

    /// What stands in a name for the key of an entry of a table whose keys
    /// the file names, as on the page of the configuration.
    const NAMED: &str = "<name>";

    fn root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
    }

    fn docs() -> PathBuf {
        root().join("doc")
    }

    #[test]
    fn describes_the_code_in_the_reference() {
        let path = docs().join("reference.json");
        let reference = reference().to_json();
        if env::var_os("CERTFORGE_UPDATE_REFERENCE").is_some() {
            fs::write(&path, &reference).unwrap();
        }
        let committed = fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == reference,
            "doc/reference.json doesn't describe the code: \
             `CERTFORGE_UPDATE_REFERENCE=1 cargo test reference` writes it again"
        );
    }

    #[test]
    fn has_a_heading_for_each_section_and_setting_in_the_guide() {
        reference().assert_configuration_documented(&docs());
    }

    #[test]
    fn names_each_variable_of_the_environment_in_the_guide() {
        reference().assert_environment_documented(&docs());
    }

    #[test]
    fn has_the_page_and_the_heading_of_each_guide() {
        reference().assert_guides_exist(&docs());
    }

    #[test]
    fn states_the_default_of_each_setting_in_the_guide() {
        let schema = schema().to_value();
        let page = fs::read_to_string(docs().join("configuration.md")).unwrap();
        let mut expected: Vec<(String, BTreeSet<String>)> = Vec::new();
        for (name, setting) in settings(&schema) {
            let default = setting.get("default").map(|value| value.to_string());
            match expected.iter_mut().find(|(each, _)| *each == name) {
                Some((_, defaults)) => defaults.extend(default),
                None => expected.push((name, default.into_iter().collect())),
            }
        }
        let wrong: Vec<String> = expected
            .into_iter()
            .filter_map(|(name, defaults)| {
                let stated = stated_defaults(&page, &name);
                (stated != defaults).then(|| format!("{name}: {defaults:?}, not {stated:?}"))
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "doc/configuration.md doesn't state the defaults that the code has, as \
             `setting: in the code, not on the page`: {wrong:#?}. Write `Default: `, then the \
             value in code, under the heading of each setting that has one, and nowhere else"
        );
    }

    #[test]
    fn takes_the_key_types_that_certforge_can_use_and_no_other() {
        let schema = schema().to_value();
        let key_type = "/properties/certificate/items/properties/key_type/oneOf";
        let choices = schema.pointer(key_type).and_then(Value::as_array).unwrap();
        let taken: Vec<&Value> = choices.iter().map(|choice| &choice["const"]).collect();
        let all = [
            KeyType::EcdsaP256,
            KeyType::EcdsaP384,
            KeyType::Rsa2048,
            KeyType::Rsa4096,
        ];
        for each in &all {
            // A type that this match leaves out doesn't build: add it to `all` too.
            match each {
                KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::Rsa2048 | KeyType::Rsa4096 => {}
            }
            let name = serde_json::to_value(each).unwrap();
            let usable = CertKeyPair::generate(each).is_ok_and(|key| {
                let read = CertKeyPair::from_pem_or_der(key.to_pem().as_bytes(), each);
                read.is_ok() && key.spki_der().is_ok()
            });
            assert!(
                taken.contains(&&name) == usable,
                "the schema of certificate.key_type {} {name}, of which certforge {} a key: \
                 change `schemars(skip)` on its variant in src/config.rs, the description of \
                 key_type and its section of doc/configuration.md",
                if usable { "leaves out" } else { "takes" },
                if usable {
                    "can make and use"
                } else {
                    "can't make or use"
                },
            );
        }
    }

    #[test]
    fn takes_the_example_configuration() {
        let path = root().join("examples/config.toml");
        Config::load(&path).unwrap_or_else(|err| panic!("examples/config.toml: {err}"));
        let text = fs::read_to_string(&path).unwrap();
        let file: toml::Table = toml::from_str(&text).unwrap();
        let errors = invalid(
            &schema().to_value(),
            &serde_json::to_value(file).unwrap(),
            "",
        );
        assert!(
            errors.is_empty(),
            "the schema refuses examples/config.toml, which certforge takes: {errors:#?}"
        );
    }

    #[test]
    fn names_only_what_the_schema_has_in_the_example() {
        let schema = schema().to_value();
        let text = fs::read_to_string(root().join("examples/config.toml")).unwrap();
        let named = named(&text);
        assert!(
            named.len() > 50,
            "found {} lines that name a key",
            named.len()
        );
        let mut errors = Vec::new();
        for Named { line, path, value } in named {
            let full = path.join(".");
            let Some((name, candidates)) = find(&schema, &path) else {
                errors.push(format!(
                    "line {line}: {full}, which the schema doesn't have"
                ));
                continue;
            };
            let table = candidates.iter().any(|each| holds_table(each));
            let Some(value) = value else {
                if !table {
                    errors.push(format!("line {line}: [{full}], which isn't a table"));
                }
                continue;
            };
            if table {
                errors.push(format!("line {line}: {full}, which is a table"));
                continue;
            }
            let parsed = toml::from_str::<toml::Table>(&format!("value = {value}"));
            let Ok(mut parsed) = parsed else {
                errors.push(format!("line {line}: {full}, whose value isn't TOML"));
                continue;
            };
            let value = serde_json::to_value(parsed.remove("value").unwrap()).unwrap();
            let refusals: Vec<Vec<String>> = candidates
                .iter()
                .map(|each| invalid(each, &value, &name))
                .collect();
            if refusals.iter().all(|refused| !refused.is_empty()) {
                errors.push(format!("line {line}: {refusals:?}"));
            }
        }
        assert!(
            errors.is_empty(),
            "examples/config.toml, in its comments or not, names what the schema doesn't have, \
             or has a value that it refuses: {errors:#?}. Change the example, or the \
             configuration in src/config.rs"
        );
    }

    /// A configuration with a table of each kind that the schema has, and of
    /// each `type` where a table has several.
    const EVERY_TABLE: &str = r#"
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

        [solver.tls]
        type = "tls-alpn-01"
        listen = "[::]:443"

        [[hook]]
        name = "reload"
        type = "systemd-reload"
        unit = "postfix.service"

        [[hook]]
        name = "restart"
        type = "systemd-restart"
        unit = "postfix.service"

        [[hook]]
        name = "deploy"
        type = "command"
        command = ["/usr/local/bin/deploy-cert"]

        [[certificate]]
        name = "mail"
        domains = ["mail.example.com"]
        solver = "dns"
        key_path = "/etc/certforge/keys/mail.key"
        cert_path = "/etc/certforge/certs/mail.pem"

          [[certificate.dane]]
          dns = "main"
          names = ["_25._tcp.mail.example.com"]

          [[certificate.hook]]
          type = "systemd-reload"
          unit = "postfix.service"

          [[certificate.hook]]
          type = "systemd-restart"
          unit = "postfix.service"

          [[certificate.hook]]
          type = "command"
          command = ["/usr/local/bin/deploy-cert"]
    "#;

    /// Adds to `found` each table of `value`, by its JSON pointer and by the
    /// keys that lead to it.
    fn add_tables(value: &Value, pointer: &str, path: &[String], found: &mut Vec<Pointed>) {
        match value {
            Value::Object(keys) => {
                found.push((pointer.to_owned(), path.to_vec()));
                for (key, value) in keys {
                    let path = [path, std::slice::from_ref(key)].concat();
                    add_tables(value, &format!("{pointer}/{key}"), &path, found);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    add_tables(item, &format!("{pointer}/{index}"), path, found);
                }
            }
            _ => {}
        }
    }

    type Pointed = (String, Vec<String>);

    #[test]
    fn refuses_a_key_that_it_doesnt_know_in_every_table() {
        let schema = schema().to_value();
        let file: toml::Table = toml::from_str(EVERY_TABLE).unwrap();
        toml::from_str::<Config>(EVERY_TABLE).unwrap();
        let file = serde_json::to_value(file).unwrap();
        let mut tables = Vec::new();
        add_tables(&file, "", &[], &mut tables);

        let mut tried = BTreeSet::new();
        let mut taken = Vec::new();
        for (pointer, path) in tables {
            let (name, candidates) = find(&schema, &path).unwrap();
            if candidates[0]["additionalProperties"].is_object() {
                // The file names the keys of this table.
                continue;
            }
            let mut file = file.clone();
            let table = file.pointer_mut(&pointer).unwrap();
            tried.insert((name.clone(), table["type"].as_str().map(str::to_owned)));
            table["mistyped"] = 1.into();
            let text = toml::to_string(&file).unwrap();
            let refused = toml::from_str::<Config>(&text)
                .is_err_and(|error| error.message().contains("unknown field `mistyped`"));
            if !refused {
                taken.push(format!("[{name}], at {pointer}"));
            }
        }
        assert!(
            taken.is_empty(),
            "certforge doesn't refuse a key that it doesn't know, by its name, in {taken:#?}: \
             give the type of the table in src/config.rs `deny_unknown_fields`"
        );

        let missing: BTreeSet<(String, Option<String>)> = settings(&schema)
            .into_iter()
            .map(|(name, setting)| {
                let (table, key) = name.rsplit_once('.').unwrap_or(("", &name));
                let kind = setting.get("const").filter(|_| key == "type");
                let kind = kind.and_then(Value::as_str).map(str::to_owned);
                (table.to_owned(), kind)
            })
            .filter(|(table, kind)| {
                !tried.iter().any(|(tried, tried_kind)| {
                    tried == table && (kind.is_none() || kind == tried_kind)
                })
            })
            .collect();
        assert!(
            missing.is_empty(),
            "EVERY_TABLE has no table, of this type if it has one, for {missing:#?}: add it, so \
             that the test tries it"
        );
    }

    #[test]
    fn takes_every_configuration_in_the_docs() {
        let schema = schema().to_value();
        let mut pages: Vec<PathBuf> = fs::read_dir(docs())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "md"))
            .collect();
        pages.push(root().join("README.md"));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        let (mut blocks, mut whole, mut errors) = (0, 0, Vec::new());
        for page in pages {
            let text = fs::read_to_string(&page).unwrap();
            let page = page.file_name().unwrap().display();
            for block in text.split("\n```toml\n").skip(1) {
                let block = block.split_once("\n```").unwrap().0;
                blocks += 1;
                for Named { path, .. } in named(block) {
                    if find(&schema, &path).is_none() {
                        errors.push(format!("{page}: {}, which isn't a key", path.join(".")));
                    }
                }
                if block.contains("[acme]") {
                    whole += 1;
                    fs::write(&path, block).unwrap();
                    if let Err(error) = Config::load(&path) {
                        errors.push(format!("{page}: {error}, in {block}"));
                    }
                }
            }
        }
        assert!(
            blocks > 10 && whole > 5,
            "found {blocks} blocks of TOML in the docs, {whole} of them with [acme]"
        );
        assert!(
            errors.is_empty(),
            "certforge refuses what the docs show: {errors:#?}"
        );
    }

    #[test]
    fn refuses_what_the_configuration_doesnt_take() {
        let schema = schema().to_value();
        let check = |text: &str| {
            let file: toml::Table = toml::from_str(text).unwrap();
            invalid(&schema, &serde_json::to_value(file).unwrap(), "")
        };
        let base = r#"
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
            listen = ["[::]:80", "0.0.0.0:8080"]

            [[hook]]
            name = "deploy"
            type = "command"
            command = ["/usr/local/bin/deploy-cert"]

            [[certificate]]
            name = "mail"
            domains = ["mail.example.com"]
            key_type = "ecdsa-p384"
            key_path = "/etc/certforge/keys/mail.key"
            cert_path = "/etc/certforge/certs/mail.pem"
            hooks = ["deploy"]

              [[certificate.dane]]
              dns = "main"
              names = ["_25._tcp.mail.example.com"]
              usage = "ee"

              [[certificate.hook]]
              type = "systemd-reload"
              unit = "postfix.service"
        "#;
        assert_eq!(check(base), Vec::<String>::new());
        let refused = [
            ("color = 1\n", "color"),
            ("[acme]\ncontact = []\n", "acme.contact"),
            (
                "[dns.other]\nserver = \"ns1.example.com\"\n",
                "tsig_key_name",
            ),
            ("[dns.main]\nport = 0\n", "port"),
            ("[solver.dns]\ntype = \"dns-02\"\n", "solver.dns"),
            ("[solver.dns]\nlisten = \"[::]:80\"\n", "solver.dns"),
            (
                "[[hook]]\nname = \"x\"\ntype = \"command\"\ncommand = []\n",
                "hook[1].command",
            ),
            (
                "[certificate]\nkey_type = \"rsa2048\"\n",
                "certificate[0].key_type",
            ),
            (
                "[certificate]\nkey_type = \"rsa-2048\"\n",
                "certificate[0].key_type",
            ),
            ("[certificate]\nname = \"\"\n", "certificate[0].name"),
            ("[certificate]\ndomains = []\n", "certificate[0].domains"),
            (
                "[certificate]\nrotate_key = \"yes\"\n",
                "certificate[0].rotate_key",
            ),
            ("[certificate]\nkey_mode = 640\n", "certificate[0].key_mode"),
            (
                "[certificate.dane]\nmatching = \"sha1\"\n",
                "certificate[0].dane[0].matching",
            ),
            (
                "[certificate.dane]\nusage = \"ta\"\n",
                "certificate[0].dane[0].usage",
            ),
            (
                "[certificate.dane]\nusage = \"pkix-ta\"\n",
                "certificate[0].dane[0].usage",
            ),
            (
                "[[certificate.hook]]\ntype = \"systemd-reload\"\n",
                "certificate[0].hook[1]",
            ),
        ];
        for (change, at) in refused {
            let text = changed(base, change);
            let errors = check(&text);
            assert!(
                errors.iter().any(|error| error.contains(at)),
                "{change:?} isn't refused at {at}: {errors:?}"
            );
        }
    }

    #[test]
    fn finds_the_keys_that_a_file_names_in_its_comments() {
        let text = "\
            # A comment = that names nothing, OR: this = either\n\
            [acme]\n\
            contact = [\"mailto:admin@example.com\"]  # who\n\
            # # directory_url = \"https://example.com/dir\"\n\
            #   [[certificate.dane]]\n\
            #   ttl = 300\n";
        let found: Vec<(usize, String, Option<String>)> = named(text)
            .into_iter()
            .map(|each| (each.line, each.path.join("."), each.value))
            .collect();
        assert_eq!(
            found,
            [
                (2, "acme".to_owned(), None),
                (
                    3,
                    "acme.contact".to_owned(),
                    Some("[\"mailto:admin@example.com\"]  # who".to_owned())
                ),
                (
                    4,
                    "acme.directory_url".to_owned(),
                    Some("\"https://example.com/dir\"".to_owned())
                ),
                (5, "certificate.dane".to_owned(), None),
                (6, "certificate.dane.ttl".to_owned(), Some("300".to_owned())),
            ]
        );
        let schema = schema().to_value();
        let path = |text: &str| text.split('.').map(str::to_owned).collect::<Vec<_>>();
        let name = |text: &str| find(&schema, &path(text)).map(|(name, _)| name);
        assert_eq!(name("dns.main.port").as_deref(), Some("dns.<name>.port"));
        assert_eq!(
            name("solver.http.webroot").as_deref(),
            Some("solver.<name>.webroot")
        );
        assert_eq!(
            name("certificate.hook.unit").as_deref(),
            Some("certificate.hook.unit")
        );
        assert_eq!(name("acme.default_solver"), None);
    }

    /// `base`, TOML, changed by `change`, TOML whose first line may be a
    /// header: the keys of `change` take the place of those of the same names
    /// in the table that a header in single brackets names, the first table
    /// of an array of tables, or at the top without a header, and a header in
    /// double brackets adds a table to an array of tables.
    fn changed(base: &str, change: &str) -> String {
        let mut file: toml::Table = toml::from_str(base).unwrap();
        let (header, keys) = match change.strip_prefix('[') {
            Some(_) => change.split_once('\n').unwrap(),
            None => ("", change),
        };
        let keys: toml::Table = toml::from_str(keys).unwrap();
        let add = header.starts_with("[[");
        let path: Vec<&str> = header.trim_matches(['[', ']']).split('.').collect();
        let mut at = &mut file;
        for (index, key) in path.iter().enumerate().filter(|(_, key)| !key.is_empty()) {
            let last = index + 1 == path.len();
            let next = at.entry(*key).or_insert_with(|| toml::Table::new().into());
            at = match next {
                toml::Value::Array(tables) => {
                    if add && last {
                        tables.push(toml::Table::new().into());
                    }
                    let table = if add && last {
                        tables.last_mut()
                    } else {
                        tables.first_mut()
                    };
                    table.and_then(toml::Value::as_table_mut).unwrap()
                }
                toml::Value::Table(table) => table,
                _ => panic!("{key} isn't a table"),
            };
        }
        at.extend(keys);
        toml::to_string(&file).unwrap()
    }

    /// A line of a file of TOML, in a comment or not, that opens a table or sets
    /// a key.
    struct Named {
        /// Its number, from 1.
        line: usize,
        /// The keys of what it names, from the top.
        path: Vec<String>,
        /// The TOML of the value of a key, with what follows it on the line.
        value: Option<String>,
    }

    /// The lines of `text`, a file of TOML, that open a table or set a key,
    /// those in comments too, each named in the table that the header above
    /// it opens, in a comment or not. A line of prose in a comment names
    /// nothing, unless it starts with a bare key and `=`.
    fn named(text: &str) -> Vec<Named> {
        let bare = |key: &str| {
            !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        };
        let mut found = Vec::new();
        let mut table: Vec<String> = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let mut line = line.trim_start();
            while let Some(rest) = line.strip_prefix('#') {
                line = rest.trim_start();
            }
            if let Some(header) = line.strip_prefix('[') {
                let header = header.trim_start_matches('[');
                let Some((name, _)) = header.split_once(']') else {
                    continue;
                };
                let keys: Vec<String> = name.split('.').map(|key| key.trim().to_owned()).collect();
                if keys.iter().all(|key| bare(key)) {
                    table = keys;
                    let path = table.clone();
                    found.push(Named {
                        line: number + 1,
                        path,
                        value: None,
                    });
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if bare(key) {
                let path = [table.as_slice(), &[key.to_owned()]].concat();
                let value = Some(value.trim().to_owned());
                found.push(Named {
                    line: number + 1,
                    path,
                    value,
                });
            }
        }
        found
    }

    /// What `path`, keys from the top, names in `schema`, as `schema()` writes
    /// it: its name as the page of the configuration has it, as
    /// `dns.<name>.server`, and its schema, or the schema of each variant that
    /// has it, if the configuration has it.
    fn find<'a>(schema: &'a Value, path: &[String]) -> Option<(String, Vec<&'a Value>)> {
        let mut name = Vec::new();
        let mut candidates = vec![schema];
        for key in path {
            let at = candidates[0];
            let at = at
                .get("items")
                .filter(|items| holds_table(items))
                .unwrap_or(at);
            let own = at.get("properties").and_then(|keys| keys.get(key));
            let variants = at
                .get("oneOf")
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            let of_variants = variants.filter_map(|variant| variant.get("properties")?.get(key));
            candidates = own.into_iter().chain(of_variants).collect();
            if !candidates.is_empty() {
                name.push(key.clone());
                continue;
            }
            let entry = at
                .get("additionalProperties")
                .filter(|entry| entry.is_object())?;
            name.push(NAMED.to_owned());
            candidates = vec![entry];
        }
        Some((name.join("."), candidates))
    }

    /// The settings of the configuration that `schema()` describes, each by
    /// its name as the page of the configuration has it and with its schema:
    /// a setting of several variants once for each.
    fn settings(schema: &Value) -> Vec<(String, &Value)> {
        let mut found = Vec::new();
        add_settings(schema, "", &mut found);
        found
    }

    /// Adds to `found` the settings of `table` at `path`, and those of the
    /// tables in it.
    fn add_settings<'a>(table: &'a Value, path: &str, found: &mut Vec<(String, &'a Value)>) {
        let variants = table
            .get("oneOf")
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        let tables = [table].into_iter().chain(variants);
        let keys = tables.filter_map(|each| each.get("properties").and_then(Value::as_object));
        for (key, schema) in keys.flatten() {
            let name = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            if !holds_table(schema) {
                found.push((name, schema));
            } else if let Some(items) = schema.get("items").filter(|items| holds_table(items)) {
                add_settings(items, &name, found);
            } else if let Some(entry) = schema.get("additionalProperties").filter(|e| e.is_object())
            {
                add_settings(entry, &format!("{name}.{NAMED}"), found);
            } else {
                add_settings(schema, &name, found);
            }
        }
    }

    /// Whether `schema` is a table or an array or a map of tables.
    fn holds_table(schema: &Value) -> bool {
        let is_table = |schema: &Value| {
            schema.get("properties").is_some()
                || schema
                    .get("oneOf")
                    .and_then(Value::as_array)
                    .is_some_and(|variants| variants.iter().any(|v| v.get("properties").is_some()))
        };
        is_table(schema)
            || schema.get("items").is_some_and(is_table)
            || schema.get("additionalProperties").is_some_and(is_table)
    }

    /// The defaults that `page` states under the heading of the setting
    /// `name`, as `Default: `, then the value in code, up to the next heading.
    fn stated_defaults(page: &str, name: &str) -> BTreeSet<String> {
        let heading = format!("### `{name}`");
        let Some(start) = page.lines().position(|line| line == heading) else {
            return BTreeSet::new();
        };
        let section: Vec<&str> = page
            .lines()
            .skip(start + 1)
            .take_while(|line| !line.starts_with('#'))
            .collect();
        let text = section.join(" ");
        text.split("Default: `")
            .skip(1)
            .filter_map(|rest| rest.split_once('`'))
            .map(|(value, _)| value.to_owned())
            .collect()
    }

    /// Why `value` isn't valid by `schema`, as `schema()` writes it, with each
    /// type in its place: nothing if it is. `at` is where the value is, for
    /// the messages. A table takes no key that neither it nor the variant
    /// that the value is of has, as a misspelled key would be.
    fn invalid(schema: &Value, value: &Value, at: &str) -> Vec<String> {
        let place = if at.is_empty() { "the top" } else { at };
        let refused = |what: String| vec![format!("{place}: {what}")];
        if let Some(kind) = schema.get("type") {
            let kinds: Vec<&str> = match kind {
                Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
                _ => kind.as_str().into_iter().collect(),
            };
            if !kinds.iter().any(|kind| is_of(value, kind)) {
                return refused(format!("{value} isn't of the type {kind}"));
            }
        }
        let mut errors = Vec::new();
        if let Some(values) = schema.get("enum").and_then(Value::as_array)
            && !values.contains(value)
        {
            errors.extend(refused(format!("{value} isn't one of {values:?}")));
        }
        if let Some(constant) = schema.get("const")
            && constant != value
        {
            errors.extend(refused(format!("{value} isn't {constant}")));
        }
        let number = |key: &str| schema.get(key).and_then(Value::as_f64);
        if let (Some(least), Some(number)) = (number("minimum"), value.as_f64())
            && number < least
        {
            errors.extend(refused(format!("{value} is less than {least}")));
        }
        if let (Some(most), Some(number)) = (number("maximum"), value.as_f64())
            && number > most
        {
            errors.extend(refused(format!("{value} is more than {most}")));
        }
        let least = |key: &str| schema.get(key).and_then(Value::as_u64).unwrap_or(0) as usize;
        if value
            .as_str()
            .is_some_and(|text| text.chars().count() < least("minLength"))
        {
            errors.extend(refused(format!("{value} is too short")));
        }
        if let Some(items) = value.as_array() {
            if items.len() < least("minItems") {
                errors.extend(refused(format!("{value} has too few items")));
            }
            if let Some(each) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    errors.extend(invalid(each, item, &format!("{at}[{index}]")));
                }
            }
        }
        if let Some(choices) = schema.get("anyOf").and_then(Value::as_array)
            && choices
                .iter()
                .all(|choice| !invalid(choice, value, at).is_empty())
        {
            errors.extend(refused(format!("{value} is none of {choices:?}")));
        }
        let variants = schema.get("oneOf").and_then(Value::as_array);
        match (value.as_object(), variants) {
            (Some(table), Some(variants)) => {
                let mut refusals: Vec<Vec<String>> = variants
                    .iter()
                    .map(|variant| table_errors(&joined(schema, variant), table, at))
                    .collect();
                let valid = refusals.iter().filter(|each| each.is_empty()).count();
                refusals.sort_by_key(Vec::len);
                match valid {
                    1 => {}
                    0 => errors.extend(refusals.swap_remove(0)),
                    _ => errors.extend(refused("is of more than one variant".to_owned())),
                }
            }
            (Some(table), None) => errors.extend(table_errors(schema, table, at)),
            (None, Some(choices)) => {
                let valid = choices
                    .iter()
                    .filter(|each| invalid(each, value, at).is_empty());
                if valid.count() != 1 {
                    errors.extend(refused(format!("{value} isn't one of {choices:?}")));
                }
            }
            (None, None) => {}
        }
        errors
    }

    /// Why the keys of `value`, a table, aren't valid by `schema`, the schema
    /// of a table: nothing if they are.
    fn table_errors(schema: &Value, table: &Map<String, Value>, at: &str) -> Vec<String> {
        let mut errors = Vec::new();
        let place = if at.is_empty() { "the top" } else { at };
        let required = schema.get("required").and_then(Value::as_array);
        for key in required.into_iter().flatten().filter_map(Value::as_str) {
            if !table.contains_key(key) {
                errors.push(format!("{place}: {key} is missing"));
            }
        }
        let keys = schema.get("properties");
        let entry = schema
            .get("additionalProperties")
            .filter(|entry| entry.is_object());
        for (key, value) in table {
            let inner = if at.is_empty() {
                key.clone()
            } else {
                format!("{at}.{key}")
            };
            match keys.and_then(|keys| keys.get(key)).or(entry) {
                Some(each) => errors.extend(invalid(each, value, &inner)),
                None => errors.push(format!("{inner}: a key that the schema doesn't have")),
            }
        }
        errors
    }

    /// The schema of a table that has the keys of `table` and those of
    /// `variant`, one of its variants.
    fn joined(table: &Value, variant: &Value) -> Value {
        let mut keys = Map::new();
        let mut required = Vec::new();
        for each in [table, variant] {
            if let Some(Value::Object(own)) = each.get("properties") {
                keys.extend(own.clone());
            }
            if let Some(Value::Array(own)) = each.get("required") {
                required.extend(own.iter().cloned());
            }
        }
        json!({"type": "object", "properties": keys, "required": required})
    }

    /// Whether `value` is of the JSON Schema type `kind`.
    fn is_of(value: &Value, kind: &str) -> bool {
        match kind {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        }
    }
}
