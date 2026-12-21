//! The reference of a tool, which `doc/reference.json` holds for the docs
//! on <https://kivalin.dev> to show: its configuration file, its command
//! line, the environment that it reads, its metrics and tables of its own.
//!
//! This file writes the format that the site reads, and knows nothing of
//! the tool that it is in, which gives it what it has. It needs `clap`,
//! with its `env` feature, and `serde_json`, and takes the JSON Schema of
//! the configuration file as JSON.
//!
//! A tool builds its [`Reference`] from what it has, and a test of the tool
//! compares the text of [`Reference::to_json`] with `doc/reference.json`.
//! In tests, `assert_guides_exist`, `assert_configuration_documented` and
//! `assert_environment_documented` check a reference against the pages of
//! the docs. They read the pages from the folder of the docs that a test
//! gives them, such as `doc/`, which a build that runs the tests has to
//! have, and the tests of this file read no folder. A tool that is only a
//! binary needs this file in its tests alone, and uses a part of it, so it
//! declares the module as `#[cfg(test)] #[allow(dead_code)] mod reference;`.
//!
//! # The format
//!
//! The reference is a JSON object, with the members of each object in the
//! order of their names. A reader leaves alone a member that it doesn't
//! know, and refuses a `format` that it doesn't know.
//!
//! - `format`: the version of the format, [`FORMAT`].
//! - `name`: the name of the tool, as its command is called.
//!
//! Each other member is a part of the reference, and a tool has the parts
//! that apply to it. A part that it doesn't have is left out: it is never
//! `null`, an empty list or an empty object.
//!
//! - `configuration`: the JSON Schema of the configuration file, of draft
//!   2020-12, which the site reads as "The page of the configuration"
//!   says. A section is an object. A setting has a `description` in
//!   Markdown, with each paragraph on a line, its `default` if it has one,
//!   and is in its section's `required` if the file has to set it.
//! - `command_line`: the command, with its `name`, its `about` if it has
//!   one, its `arguments`, possibly none, and its `subcommands` if it has
//!   any, each a command of this same shape, all in the order of `--help`.
//!   The `help` subcommand that clap adds is left out. A reader names a
//!   subcommand by its path below the command, as in `key add`, and an
//!   argument of a subcommand by that path and the argument, as in
//!   `key add --file`.
//! - `environment`: the variables of the environment that the tool reads
//!   and that no argument has as its `env`, in the order that the tool
//!   gives them, each with its `name`, its `help` and the `default` that
//!   applies when it isn't set, if there is one.
//! - `metrics`: the metrics that the tool reports, in their order, each
//!   with its `name`, its `type` (`counter`, `gauge` or `histogram`), the
//!   names of its `labels`, its `help` and, for a histogram, the upper
//!   bounds of its `buckets`. A sample of a histogram has `le` among its
//!   labels too.
//! - `tables`: tables of what is neither a setting, an argument, a variable
//!   nor a metric, such as the functions of a script language.
//! - `guides`: the pages of the docs that explain the `configuration`, the
//!   `command_line`, the `environment` and the `metrics`, each a path from
//!   the folder of the docs, which holds the reference, with a fragment if
//!   it is a section of the page: `usage.md`, `operating.md#metrics`. The
//!   page of the configuration has a heading for each section and each
//!   setting, which the reference of each links to.
//!
//! An argument has its `long` and its `short` name without their dashes,
//! and the `value_name` of the value that it takes: one without either name
//! is positional. `required` is `true` for an argument that has to be
//! given. It has the `default` of the value that it takes, a string, or a
//! list of strings if there are several, the `env`ironment variable that
//! sets it too, the `values` that it takes if they are few, each with its
//! `name` and its `help`, and its own `help`, as `-h` shows it. `global` is
//! `true` for an argument that the subcommands of its command take too,
//! which they don't repeat. The arguments of a subcommand leave out
//! `--help` and `--version`, which the command lists. An argument leaves
//! out a member that doesn't apply to it.
//!
//! A table has an `id` of lower-case letters, digits and hyphens, which is
//! the path of its page: unique in the file, and none of `configuration`,
//! `command-line`, `environment` and `metrics`. It has a `title`, a noun
//! phrase in sentence case, as in `Script functions`, its `description` if
//! it has one, the `guide` that explains it, if there is one, as the
//! members of `guides` give one, the `name_title` of its first column,
//! which has the name of each row, its other `columns`, in order, each with
//! its `id`, its `title` and `code`, `true` if its cells are code, and its
//! `rows`, in order. A row has its `name`, unique in the table, shown as
//! code and used as the anchor of the row, and its `cells`, an object with
//! a member for each column that it has a value for, by the `id` of the
//! column. A cell is a string, or a list of strings shown one to a line.
//!
//! The `about` of a command, the `help` of an argument, of one of its
//! values, of a variable and of a metric, the `description` of a table and
//! a cell that isn't code are text with code in backticks.
//!
//! # The page of the configuration
//!
//! The page that `guides` names for the `configuration` has a heading for
//! each section and each setting, with its name in code, and the site links
//! each to its heading. `assert_configuration_documented` fails on a page
//! that leaves one out, has two for one, or has one for a name that the
//! configuration doesn't have, and on a schema that the site refuses,
//! saying where.
//!
//! - A setting is a key that holds no table, a table of values such as a
//!   map of strings included. Its name is its path, with dots, and its
//!   heading is of level 3: ``### `server.listen` ``.
//! - A section is a table with a setting of its own. Its heading is of
//!   level 2, its name in brackets: ``## `[server]` ``. The top and a table
//!   without a setting of its own have none.
//! - An entry of a table whose keys the file names, a map of structs in
//!   `additionalProperties`, has `<name>` for its key:
//!   ``## `[peer.<name>]` ``, ``### `peer.<name>.address` ``.
//! - The table of an array of tables, a `Vec` of structs in `items`, is a
//!   section in double brackets even without a setting of its own, and the
//!   array adds nothing to the names: ``## `[[job]]` ``,
//!   ``### `job.name` ``.
//! - These nest key by key, as in ``## `[[peer.<name>.route]]` ``.
//! - Variants are a `oneOf` of tables that each require the same key, the
//!   tag, set to a string `const` of their own, as serde's internally
//!   tagged enums have them. The tag is a setting of their table, which
//!   makes it a section, and each key of a variant is named as one of the
//!   table, with one heading however many variants have it. The keys
//!   beside the `oneOf`, as a flattened enum has them, are the table's own.
//! - A `$ref` to a type of `$defs` that holds a table is read in its place,
//!   with the keys beside it winning, and one to a value is a setting.
//!   `null` is left out of a list of types, of `anyOf` and `oneOf`, and as
//!   a default, so that an `Option` is a key that may be left out.
//!
//! The site refuses, and so does the check:
//!
//! - a key, or a value of a tag, that isn't a bare key of TOML, made of
//!   letters, digits, `_` and `-`;
//! - a `$ref` that isn't to a type of `$defs`, and a type that is in
//!   itself;
//! - `allOf`, `not`, `if`, `patternProperties`, `dependentSchemas`,
//!   `prefixItems` and `propertyNames`, and `items` that is a list;
//! - a key that is either a table or a value, such as `anyOf` of a table
//!   and a string, or `oneOf` that mixes tables and values;
//! - variants without a tag, or with more than one;
//! - a variant that has a table, variants or keys that the file names;
//! - a key that both a table and one of its variants have, or that is its
//!   tag;
//! - a table with keys of its own and keys that the file names, as a
//!   flattened map beside fields has them;
//! - an array of arrays of tables, and an array of tables whose keys the
//!   file names, which no heading can show;
//! - two names whose headings would have the same anchor, as GitHub makes
//!   it: a setting `ab` beside a setting `b` of a section `[a]`.

use std::collections::BTreeSet;

use clap::{Arg, ArgAction, Command};
use serde_json::{Map, Value, json};

/// The version of the format. It goes up when a reader written for the
/// version before would misread or refuse the file: when a member changes
/// what it means, goes away or stops being required. It doesn't when a
/// member is added that an older reader can leave alone.
pub const FORMAT: u32 = 2;

/// The paths of the pages of the parts, which no table can have.
const PART_PATHS: [&str; 4] = ["configuration", "command-line", "environment", "metrics"];

/// The reference of a tool, with the parts that it is given.
#[derive(Clone, Debug)]
pub struct Reference {
    name: String,
    configuration: Option<Value>,
    command_line: Option<Command>,
    environment: Vec<Variable>,
    metrics: Vec<Metric>,
    tables: Vec<Table>,
    guides: Map<String, Value>,
}

impl Reference {
    /// The reference of the tool whose command is called `name`, with no
    /// part yet.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            configuration: None,
            command_line: None,
            environment: Vec::new(),
            metrics: Vec::new(),
            tables: Vec::new(),
            guides: Map::new(),
        }
    }

    /// Has the configuration file that `schema` describes, a JSON Schema of
    /// draft 2020-12.
    pub fn configuration(mut self, schema: Value) -> Self {
        self.configuration = Some(schema);
        self
    }

    /// Has the command line that `command` parses.
    pub fn command_line(mut self, command: Command) -> Self {
        self.command_line = Some(command);
        self
    }

    /// Adds `variables` to the variables of the environment.
    pub fn environment(mut self, variables: impl IntoIterator<Item = Variable>) -> Self {
        self.environment.extend(variables);
        self
    }

    /// Adds `metrics` to the metrics.
    pub fn metrics(mut self, metrics: impl IntoIterator<Item = Metric>) -> Self {
        self.metrics.extend(metrics);
        self
    }

    /// Adds `table` to the tables.
    pub fn table(mut self, table: Table) -> Self {
        self.tables.push(table);
        self
    }

    /// Has `path` as the guide of `part`: the page of the docs that
    /// explains it, from the folder of the docs, with a fragment if it is a
    /// section of the page.
    pub fn guide(mut self, part: Part, path: impl Into<String>) -> Self {
        self.guides
            .insert(part.key().to_owned(), path.into().into());
        self
    }

    /// The text of `doc/reference.json`.
    ///
    /// # Panics
    ///
    /// If the `id` of a table isn't made of lower-case letters, digits and
    /// hyphens, is the path of a part or is that of another table, if two
    /// rows of a table have the same name, or if a row has a cell in a
    /// column that its table doesn't have.
    pub fn to_json(&self) -> String {
        let mut reference = Map::new();
        let mut add = |name: &str, value: Value| {
            reference.insert(name.to_owned(), value);
        };
        add("format", FORMAT.into());
        add("name", self.name.as_str().into());
        if let Some(schema) = &self.configuration {
            add("configuration", schema.clone());
        }
        if let Some(command) = &self.command_line {
            let mut command = command.clone();
            command.build();
            add("command_line", command_line(&command, None));
        }
        if !self.environment.is_empty() {
            let variables = self.environment.iter().map(Variable::to_json);
            add("environment", variables.collect());
        }
        if !self.metrics.is_empty() {
            add(
                "metrics",
                self.metrics.iter().map(Metric::to_json).collect(),
            );
        }
        if !self.tables.is_empty() {
            let mut ids = BTreeSet::new();
            for table in &self.tables {
                let id = table.id.as_str();
                assert!(ids.insert(id), "two tables have the id {id:?}");
            }
            add("tables", self.tables.iter().map(Table::to_json).collect());
        }
        if !self.guides.is_empty() {
            add("guides", self.guides.clone().into());
        }
        let mut reference = Value::Object(reference);
        reference.sort_all_objects();
        let mut text = serde_json::to_string_pretty(&reference).expect("the reference is JSON");
        text.push('\n');
        text
    }
}

/// A part of the reference that a guide explains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The configuration file.
    Configuration,
    /// The command line.
    CommandLine,
    /// The variables of the environment.
    Environment,
    /// The metrics.
    Metrics,
}

impl Part {
    /// The member of the part in the reference and in `guides`.
    fn key(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::CommandLine => "command_line",
            Self::Environment => "environment",
            Self::Metrics => "metrics",
        }
    }
}

/// A variable of the environment that the tool reads, and that no argument
/// has as its `env`.
#[derive(Clone, Debug)]
pub struct Variable {
    name: String,
    help: String,
    default: Option<String>,
}

impl Variable {
    /// The variable `name`, which does what `help` says, in text with code
    /// in backticks.
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            help: help.into(),
            default: None,
        }
    }

    /// Has `default` apply when the variable isn't set.
    pub fn default(mut self, default: impl Into<String>) -> Self {
        self.default = Some(default.into());
        self
    }

    fn to_json(&self) -> Value {
        let mut variable = json!({"name": self.name, "help": self.help});
        if let Some(default) = &self.default {
            variable["default"] = default.as_str().into();
        }
        variable
    }
}

/// A metric that the tool reports.
#[derive(Clone, Debug)]
pub struct Metric {
    name: String,
    kind: &'static str,
    labels: Vec<String>,
    help: String,
    buckets: Option<Vec<f64>>,
}

impl Metric {
    /// The counter `name`, a number that only grows, which counts what
    /// `help` says.
    pub fn counter(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self::new(name, "counter", help, None)
    }

    /// The gauge `name`, a number that goes up and down, which measures
    /// what `help` says.
    pub fn gauge(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self::new(name, "gauge", help, None)
    }

    /// The histogram `name`, which counts what `help` says in buckets with
    /// the upper bounds `buckets`.
    pub fn histogram(
        name: impl Into<String>,
        help: impl Into<String>,
        buckets: impl IntoIterator<Item = f64>,
    ) -> Self {
        Self::new(name, "histogram", help, Some(buckets.into_iter().collect()))
    }

    fn new(
        name: impl Into<String>,
        kind: &'static str,
        help: impl Into<String>,
        buckets: Option<Vec<f64>>,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            labels: Vec::new(),
            help: help.into(),
            buckets,
        }
    }

    /// Has the labels `labels`, in the order that a sample has their
    /// values.
    pub fn labels<S: Into<String>>(mut self, labels: impl IntoIterator<Item = S>) -> Self {
        self.labels = labels.into_iter().map(Into::into).collect();
        self
    }

    fn to_json(&self) -> Value {
        let mut metric = json!({
            "name": self.name,
            "type": self.kind,
            "labels": self.labels,
            "help": self.help,
        });
        if let Some(buckets) = &self.buckets {
            metric["buckets"] = json!(buckets);
        }
        metric
    }
}

/// A table of what is neither a setting, an argument, a variable nor a
/// metric.
#[derive(Clone, Debug)]
pub struct Table {
    id: String,
    title: String,
    description: Option<String>,
    guide: Option<String>,
    name_title: String,
    columns: Vec<Value>,
    rows: Vec<Row>,
}

impl Table {
    /// The table whose page has the path `id`, with the title `title`, a
    /// noun phrase in sentence case, and `name_title` as the heading of the
    /// column of the names of its rows.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        name_title: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            description: None,
            guide: None,
            name_title: name_title.into(),
            columns: Vec::new(),
            rows: Vec::new(),
        }
    }

    /// Has `description`, in text with code in backticks, say what the
    /// table lists.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Has `path` as its guide, as [`Reference::guide`] takes one.
    pub fn guide(mut self, path: impl Into<String>) -> Self {
        self.guide = Some(path.into());
        self
    }

    /// Adds the column `id`, with the title `title`, whose cells are text
    /// with code in backticks.
    pub fn column(self, id: impl Into<String>, title: impl Into<String>) -> Self {
        self.add_column(id.into(), title.into(), false)
    }

    /// Adds the column `id`, with the title `title`, whose cells are code.
    pub fn code_column(self, id: impl Into<String>, title: impl Into<String>) -> Self {
        self.add_column(id.into(), title.into(), true)
    }

    fn add_column(mut self, id: String, title: String, code: bool) -> Self {
        let mut column = json!({"id": id, "title": title});
        if code {
            column["code"] = true.into();
        }
        self.columns.push(column);
        self
    }

    /// Adds `rows` to the rows.
    pub fn rows(mut self, rows: impl IntoIterator<Item = Row>) -> Self {
        self.rows.extend(rows);
        self
    }

    fn to_json(&self) -> Value {
        let id = &self.id;
        let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        assert!(
            !id.is_empty() && id.chars().all(valid) && !PART_PATHS.contains(&id.as_str()),
            "a table can't have the id {id:?}"
        );
        let columns = self
            .columns
            .iter()
            .filter_map(|column| column["id"].as_str());
        let columns: BTreeSet<&str> = columns.collect();
        let mut names = BTreeSet::new();
        let mut rows = Vec::new();
        for row in &self.rows {
            let name = &row.name;
            assert!(names.insert(name), "table {id} has two rows named {name:?}");
            for column in row.cells.keys() {
                assert!(
                    columns.contains(column.as_str()),
                    "row {name:?} of table {id} has a cell in column {column:?}, \
                     which it doesn't have"
                );
            }
            rows.push(json!({"name": name, "cells": row.cells}));
        }
        let mut table = json!({
            "id": id,
            "title": self.title,
            "name_title": self.name_title,
            "columns": self.columns,
            "rows": rows,
        });
        if let Some(description) = &self.description {
            table["description"] = description.as_str().into();
        }
        if let Some(guide) = &self.guide {
            table["guide"] = guide.as_str().into();
        }
        table
    }
}

/// A row of a table.
#[derive(Clone, Debug)]
pub struct Row {
    name: String,
    cells: Map<String, Value>,
}

impl Row {
    /// The row of `name`, with no cell yet.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            cells: Map::new(),
        }
    }

    /// Has `text` in the column `column`.
    pub fn cell(mut self, column: impl Into<String>, text: impl Into<String>) -> Self {
        self.cells.insert(column.into(), text.into().into());
        self
    }

    /// Has `lines` in the column `column`, shown one to a line.
    pub fn lines<S: Into<String>>(
        mut self,
        column: impl Into<String>,
        lines: impl IntoIterator<Item = S>,
    ) -> Self {
        let lines: Vec<String> = lines.into_iter().map(Into::into).collect();
        self.cells.insert(column.into(), lines.into());
        self
    }
}

/// The command line of `command`, which is built. `above` has the ids of
/// the global arguments of the commands above a subcommand, which it
/// doesn't repeat, and is `None` for the command itself.
fn command_line<'a>(command: &'a Command, above: Option<&BTreeSet<&'a str>>) -> Value {
    let mut line = Map::new();
    line.insert("name".to_owned(), command.get_name().into());
    if let Some(about) = command.get_about().or(command.get_long_about()) {
        line.insert("about".to_owned(), about.to_string().into());
    }
    let shown = |arg: &&Arg| match above {
        _ if arg.is_hide_set() => false,
        None => true,
        Some(above) => !above.contains(arg.get_id().as_str()) && !prints_help_or_version(arg),
    };
    let mut arguments: Vec<&Arg> = command.get_arguments().filter(shown).collect();
    arguments.sort_by_key(|arg| {
        (
            !arg.is_positional(),
            arg.get_index(),
            arg.get_display_order(),
        )
    });
    let arguments: Vec<Value> = arguments.into_iter().map(argument).collect();
    line.insert("arguments".to_owned(), arguments.into());

    let mut globals = above.cloned().unwrap_or_default();
    let own = command.get_arguments().filter(|arg| arg.is_global_set());
    globals.extend(own.map(|arg| arg.get_id().as_str()));
    let added_help = !command.is_disable_help_subcommand_set();
    let mut subcommands: Vec<&Command> = command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && !(added_help && sub.get_name() == "help"))
        .collect();
    subcommands.sort_by_key(|sub| sub.get_display_order());
    if !subcommands.is_empty() {
        let subcommands = subcommands.into_iter();
        let subcommands = subcommands.map(|sub| command_line(sub, Some(&globals)));
        line.insert("subcommands".to_owned(), subcommands.collect());
    }
    line.into()
}

/// Whether `arg` is `--help`, `--version` or another argument that prints
/// the help or the version.
fn prints_help_or_version(arg: &Arg) -> bool {
    matches!(
        arg.get_action(),
        ArgAction::Help | ArgAction::HelpShort | ArgAction::HelpLong | ArgAction::Version
    )
}

fn argument(arg: &Arg) -> Value {
    let mut argument = Map::new();
    let mut add = |name: &str, value: Value| {
        argument.insert(name.to_owned(), value);
    };
    if let Some(long) = arg.get_long() {
        add("long", long.into());
    }
    if let Some(short) = arg.get_short() {
        add("short", short.to_string().into());
    }
    let takes_values = arg.get_action().takes_values();
    if takes_values {
        let name = match arg.get_value_names() {
            Some(names) => names.iter().map(ToString::to_string).collect(),
            None => vec![arg.get_id().as_str().to_uppercase()],
        };
        add("value_name", name.join(" ").into());
    }
    if arg.is_required_set() {
        add("required", true.into());
    }
    if arg.is_global_set() {
        add("global", true.into());
    }
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect();
    match defaults.as_slice() {
        _ if !takes_values || arg.is_hide_default_value_set() => {}
        [] => {}
        [default] => add("default", default.as_str().into()),
        _ => add("default", defaults.into()),
    }
    if let Some(env) = arg.get_env() {
        add("env", env.to_string_lossy().into());
    }
    let values: Vec<Value> = arg
        .get_possible_values()
        .iter()
        .filter(|value| !value.is_hide_set())
        .map(|value| {
            let mut possible = Map::new();
            possible.insert("name".to_owned(), value.get_name().into());
            if let Some(help) = value.get_help() {
                possible.insert("help".to_owned(), help.to_string().into());
            }
            possible.into()
        })
        .collect();
    if !values.is_empty() {
        add("values", values.into());
    }
    if let Some(help) = arg.get_help().or(arg.get_long_help()) {
        add("help", help.to_string().into());
    }
    argument.into()
}

#[cfg(test)]
mod checks {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Display;
    use std::fs;
    use std::path::Path;

    use serde_json::{Map, Value};

    use super::{Part, Reference};

    impl Reference {
        /// Asserts that each guide, of a part or of a table, is a page in
        /// `docs`, the folder of the docs, with a heading for its fragment
        /// if it has one, by the anchor that GitHub gives the heading.
        pub fn assert_guides_exist(&self, docs: &Path) {
            let parts = self.guides.values().filter_map(Value::as_str);
            let tables = self
                .tables
                .iter()
                .filter_map(|table| table.guide.as_deref());
            for guide in parts.chain(tables) {
                let (file, fragment) = match guide.split_once('#') {
                    Some((file, fragment)) => (file, Some(fragment)),
                    None => (guide, None),
                };
                let page = fs::read_to_string(docs.join(file))
                    .unwrap_or_else(|err| panic!("reading {file}, the page of {guide}: {err}"));
                if let Some(fragment) = fragment {
                    assert!(
                        anchors(&page).contains(fragment),
                        "{file} has no heading with the anchor of {guide}"
                    );
                }
            }
        }

        /// Asserts that the page of the guide of the configuration in
        /// `docs` has a heading for each setting and for each section of
        /// the configuration, once, and none for one that it doesn't have,
        /// as "The page of the configuration" says.
        ///
        /// # Panics
        ///
        /// Also if the configuration has what the site refuses, saying
        /// where it is.
        pub fn assert_configuration_documented(&self, docs: &Path) {
            let schema = self.configuration.as_ref();
            let schema = schema.expect("the reference has a configuration");
            let (file, page) = self.page(Part::Configuration, docs);
            assert_documented(schema, file, &page);
        }

        /// Asserts that the page of the guide of the environment in `docs`
        /// names each variable of the environment in code.
        pub fn assert_environment_documented(&self, docs: &Path) {
            let (file, page) = self.page(Part::Environment, docs);
            let missing: Vec<&str> = self
                .environment
                .iter()
                .map(|variable| variable.name.as_str())
                .filter(|name| !page.contains(&format!("`{name}`")))
                .collect();
            assert!(missing.is_empty(), "{file} doesn't name {missing:?}");
        }

        /// The file and the text of the page of the guide of `part` in
        /// `docs`.
        fn page(&self, part: Part, docs: &Path) -> (&str, String) {
            let guide = self.guides.get(part.key()).and_then(Value::as_str);
            let guide =
                guide.unwrap_or_else(|| panic!("the reference has no guide of the {part:?}"));
            let file = guide.split('#').next().unwrap_or(guide);
            let page = fs::read_to_string(docs.join(file))
                .unwrap_or_else(|err| panic!("reading {file}: {err}"));
            (file, page)
        }
    }

    /// What stands in a name for the key of an entry of a table whose keys
    /// the file names.
    const NAMED: &str = "<name>";

    /// What JSON Schema has that the site can't show, wherever it is.
    const UNREADABLE: [&str; 7] = [
        "allOf",
        "not",
        "if",
        "patternProperties",
        "dependentSchemas",
        "prefixItems",
        "propertyNames",
    ];

    /// A section of the configuration file, or its top.
    struct Section {
        /// Its name, as in `server.tls`, `peer.<name>` or `job`: empty for
        /// the top.
        name: String,
        /// Whether it is the table of an array of tables.
        array: bool,
        /// The names of its own settings, then that of its tag if it has
        /// variants.
        settings: Vec<String>,
        /// The names of the settings of its variants, each once.
        variants: Vec<String>,
    }

    /// What a key of a table holds, when it holds a table.
    enum Shape {
        /// A table, with keys of its own or variants.
        Table(Map<String, Value>),
        /// The entries of a table whose keys the file names, each of this
        /// schema.
        Named(Value),
        /// The tables of an array of tables, each of this schema.
        Array(Value),
    }

    /// Asserts that `page`, the text of `file`, has a heading of level 3
    /// for each setting of the configuration that `schema` describes and
    /// one of level 2 for each of its sections, each once, and none for a
    /// name that the configuration doesn't have.
    fn assert_documented(schema: &Value, file: &str, page: &str) {
        let (mut settings, mut tables) = (BTreeSet::new(), BTreeSet::new());
        for section in sections(schema) {
            if !section.name.is_empty() {
                tables.insert(section_name(&section.name, section.array));
            }
            settings.extend(section.settings);
            settings.extend(section.variants);
        }
        let (mut missing, mut stale, mut repeated) = (Vec::new(), Vec::new(), Vec::new());
        for (level, names) in [(3, &settings), (2, &tables)] {
            let documented = named_headings(page, level);
            let left_out = names.iter().filter(|name| !documented.contains_key(*name));
            missing.extend(left_out.cloned());
            for (name, count) in documented {
                if !names.contains(&name) {
                    stale.push(name.clone());
                }
                if count > 1 {
                    repeated.push(name);
                }
            }
        }
        assert!(
            missing.is_empty() && stale.is_empty() && repeated.is_empty(),
            "{file} leaves out {missing:?}, names {stale:?}, which the code doesn't have, \
             and has more than one heading for {repeated:?}"
        );
    }

    /// The sections of the configuration that `schema` describes, each with
    /// its settings: the top first, then each section followed by those in
    /// it, in the order of the keys. A table without a setting of its own
    /// isn't one, but the top and the table of an array of tables are.
    ///
    /// # Panics
    ///
    /// If the schema has what the site refuses, saying where it is.
    fn sections(schema: &Value) -> Vec<Section> {
        let mut schema = schema.clone();
        schema.sort_all_objects();
        let top = schema.as_object().filter(|top| is_table(top));
        let Some(top) = top else {
            refuse("isn't a schema of an object");
        };
        let none = Map::new();
        let defs = top.get("$defs").and_then(Value::as_object);
        let mut found = Vec::new();
        walk(top, "", false, defs.unwrap_or(&none), &[], &mut found);
        found.retain(|section| {
            section.name.is_empty() || section.array || !section.settings.is_empty()
        });
        let mut anchors = BTreeMap::new();
        for section in &found {
            let named = !section.name.is_empty();
            let heading = named.then(|| section_name(&section.name, section.array));
            let names = heading
                .iter()
                .chain(&section.settings)
                .chain(&section.variants);
            for name in names {
                let anchor = anchor(name);
                let other = anchors.insert(anchor.clone(), name.clone());
                if let Some(other) = other.filter(|other| other != name) {
                    refuse(format!(
                        "has {other} and {name}, whose headings would have the same anchor, \
                         {anchor}"
                    ));
                }
            }
        }
        found
    }

    /// Adds to `found` the section of `table` at `path`, the table of an
    /// array of tables if `array`, then the sections in it. `seen` has the
    /// types of `$defs` that it is in.
    fn walk(
        table: &Map<String, Value>,
        path: &str,
        array: bool,
        defs: &Map<String, Value>,
        seen: &[String],
        found: &mut Vec<Section>,
    ) {
        let at = table_name(path, array);
        let name = |key: &str| {
            if !is_bare(key) {
                refuse(format!(
                    "has the key {key:?} in {at}, which isn't a bare key of TOML"
                ));
            }
            join(path, key)
        };
        let mut section = Section {
            name: path.to_owned(),
            array,
            settings: Vec::new(),
            variants: Vec::new(),
        };
        let mut inside = Vec::new();
        let own: Vec<(&String, &Value)> = properties(table).collect();
        for &(key, property) in &own {
            let full = name(key);
            let schema = resolve(property, defs, &full, seen);
            let deeper = [seen, chain(property, defs).as_slice()].concat();
            match shape_of(&schema, defs, &full, &deeper) {
                None => section.settings.push(full),
                Some(shape) => inside.push((shape, full, deeper)),
            }
        }
        let is_own = |key: &str| own.iter().any(|&(other, _)| other == key);
        if let Some(variants) = branches(table, defs, &at, seen) {
            let tag = tag_of(&variants, &at);
            if is_own(&tag) {
                let full = join(path, &tag);
                refuse(format!("has {full} in {at} and as the tag of its variants"));
            }
            section.settings.push(name(&tag));
            for variant in &variants {
                let value = tag_value(variant, &tag).unwrap_or_default();
                let variant_at = format!("the variant {tag} = {value:?} of {at}");
                if !is_bare(&value) {
                    refuse(format!(
                        "has {variant_at}, whose value isn't a bare key of TOML"
                    ));
                }
                let entry = variant.get("additionalProperties");
                if variant.contains_key("oneOf") || entry.is_some_and(Value::is_object) {
                    refuse(format!(
                        "has {variant_at}, which has variants or keys that the file names, \
                         which a variant can't"
                    ));
                }
                for (key, property) in properties(variant).filter(|&(key, _)| *key != tag) {
                    let full = name(key);
                    if is_own(key) {
                        refuse(format!("has {full} in {at} and in {variant_at}"));
                    }
                    let schema = resolve(property, defs, &full, seen);
                    if shape_of(&schema, defs, &full, seen).is_some() {
                        refuse(format!(
                            "has the table {full} in {variant_at}, \
                             where a variant has settings alone"
                        ));
                    }
                    if !section.variants.contains(&full) {
                        section.variants.push(full);
                    }
                }
            }
        }
        found.push(section);
        for (shape, full, deeper) in inside {
            place(shape, &full, false, defs, &deeper, found);
        }
    }

    /// Adds to `found` the sections that the key at `path` holds, as
    /// `shape` says: a table, the table of an array of tables if `array`,
    /// the entries of a table whose keys the file names, or the tables of
    /// an array.
    fn place(
        shape: Shape,
        path: &str,
        array: bool,
        defs: &Map<String, Value>,
        seen: &[String],
        found: &mut Vec<Section>,
    ) {
        let (each, name, in_array) = match shape {
            Shape::Table(table) => return walk(&table, path, array, defs, seen, found),
            Shape::Named(entry) => (entry, join(path, NAMED), false),
            Shape::Array(items) => (items, path.to_owned(), true),
        };
        let inner = resolve(&each, defs, &name, seen);
        let deeper = [seen, chain(&each, defs).as_slice()].concat();
        let Some(shape) = shape_of(&inner, defs, &name, &deeper) else {
            refuse(format!("has {name}, which is either a table or a value"));
        };
        match shape {
            Shape::Array(_) if in_array => refuse(format!(
                "has {path}, an array of arrays of tables, which TOML has no heading for"
            )),
            Shape::Named(_) if in_array => refuse(format!(
                "has {path}, an array of tables whose keys the file names, \
                 which the site can't show"
            )),
            _ => place(shape, &name, in_array, defs, &deeper, found),
        }
    }

    /// What the schema of a key, `resolve`d, holds, at the name `at`, in
    /// the types of `$defs` that `seen` has: nothing for a value.
    fn shape_of(
        schema: &Map<String, Value>,
        defs: &Map<String, Value>,
        at: &str,
        seen: &[String],
    ) -> Option<Shape> {
        if schema.get("items").is_some_and(Value::is_array) {
            refuse(format!(
                "has {at}, an array whose items are a list, which the site can't show"
            ));
        }
        if !holds_table(schema, defs, at, seen) {
            return None;
        }
        let entry = schema
            .get("additionalProperties")
            .filter(|entry| entry.is_object());
        if is_table(schema) || branches(schema, defs, at, seen).is_some() {
            if entry.is_some() {
                refuse(format!(
                    "has {at}, a table with keys of its own and keys that the file names"
                ));
            }
            return Some(Shape::Table(schema.clone()));
        }
        if let Some(entry) = entry {
            return Some(Shape::Named(entry.clone()));
        }
        if let Some(items) = schema.get("items").filter(|_| is_array(schema)) {
            return Some(Shape::Array(items.clone()));
        }
        refuse(format!("has {at}, which is either a table or a value"));
    }

    /// Whether `schema` is a table or holds one, which a setting can't.
    fn holds_table(
        schema: &Map<String, Value>,
        defs: &Map<String, Value>,
        at: &str,
        seen: &[String],
    ) -> bool {
        let holds = |inner: &Value| holds_table(&resolve(inner, defs, at, seen), defs, at, seen);
        if is_table(schema) {
            return true;
        }
        let entry = schema
            .get("additionalProperties")
            .filter(|entry| entry.is_object());
        if entry.is_some_and(holds) {
            return true;
        }
        if let Some(items) = schema.get("items").filter(|_| is_array(schema)) {
            return holds(items);
        }
        let choices = ["oneOf", "anyOf"].map(|key| schema.get(key).and_then(Value::as_array));
        choices.into_iter().flatten().flatten().any(holds)
    }

    /// The variants of a table, `resolve`d, if its `oneOf` has tables:
    /// nothing if it has values alone.
    fn branches(
        schema: &Map<String, Value>,
        defs: &Map<String, Value>,
        at: &str,
        seen: &[String],
    ) -> Option<Vec<Map<String, Value>>> {
        let choices = schema.get("oneOf")?.as_array()?;
        let all: Vec<Map<String, Value>> = choices
            .iter()
            .map(|choice| resolve(choice, defs, at, seen))
            .collect();
        let tables = all
            .iter()
            .filter(|choice| holds_table(choice, defs, at, seen))
            .count();
        if tables == 0 {
            return None;
        }
        if tables < all.len() || !all.iter().all(is_table) {
            refuse(format!(
                "has {at}, whose choices aren't all tables with keys of their own"
            ));
        }
        Some(all)
    }

    /// The tag of `variants`, at `at`: the one key that each requires and
    /// sets to a string of its own.
    fn tag_of(variants: &[Map<String, Value>], at: &str) -> String {
        let tags: Vec<&str> = properties(&variants[0])
            .map(|(key, _)| key.as_str())
            .filter(|key| {
                let values: Option<BTreeSet<String>> = variants
                    .iter()
                    .map(|variant| tag_value(variant, key))
                    .collect();
                values.is_some_and(|values| values.len() == variants.len())
            })
            .collect();
        match tags.as_slice() {
            [tag] => (*tag).to_owned(),
            [] => refuse(format!(
                "has variants in {at} without a tag, \
                 a key that each requires and sets to a value of its own"
            )),
            _ => refuse(format!(
                "has variants in {at} with more than one tag: {}",
                tags.join(", ")
            )),
        }
    }

    /// The value that `variant` requires its key `key` to be, if it is a
    /// string.
    fn tag_value(variant: &Map<String, Value>, key: &str) -> Option<String> {
        let property = variant.get("properties")?.get(key)?;
        let value = match property.get("const").filter(|value| !value.is_null()) {
            Some(value) => value,
            None => match property.get("enum").and_then(Value::as_array)?.as_slice() {
                [value] => value,
                _ => return None,
            },
        };
        let required = variant.get("required").and_then(Value::as_array);
        let required = required.is_some_and(|keys| keys.iter().any(|each| each == key));
        value.as_str().filter(|_| required).map(str::to_owned)
    }

    /// `schema` as the site reads it: without `null`, and with the type of
    /// `$defs` that it refers to in its place if that type holds a table,
    /// the keys beside the `$ref` winning. `at` is its name, and `seen` has
    /// the types that it is in already, which it can't be in again.
    fn resolve(
        schema: &Value,
        defs: &Map<String, Value>,
        at: &str,
        seen: &[String],
    ) -> Map<String, Value> {
        let Some(schema) = schema.as_object() else {
            refuse(format!("has {at}, which isn't a schema"));
        };
        if let Some(key) = UNREADABLE.iter().find(|key| schema.contains_key(**key)) {
            refuse(format!("has {at} with {key}, which the site can't show"));
        }
        let mut schema = without_null(schema);
        let Some(reference) = schema.remove("$ref") else {
            return schema;
        };
        let Some(name) = definition(&reference).filter(|name| defs.contains_key(*name)) else {
            let reference = reference
                .as_str()
                .map_or_else(|| reference.to_string(), str::to_owned);
            refuse(format!(
                "has {at}, which refers to {reference}, which isn't a type of its $defs"
            ));
        };
        if seen.iter().any(|each| each == name) {
            refuse(format!("has {at}, which refers to {name} in {name}"));
        }
        let mut seen = seen.to_vec();
        seen.push(name.to_owned());
        let mut target = resolve(&defs[name], defs, at, &seen);
        if !holds_table(&target, defs, at, &seen) {
            schema.insert("$ref".to_owned(), reference);
            return schema;
        }
        target.extend(schema);
        target
    }

    /// The types of `$defs` that `schema` refers to, one through the next,
    /// which the sections in it are in.
    fn chain(schema: &Value, defs: &Map<String, Value>) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let mut at = schema.as_object().map(without_null);
        while let Some(name) = at
            .as_ref()
            .and_then(|at| definition(at.get("$ref")?))
            .map(str::to_owned)
        {
            if names.contains(&name) || !defs.contains_key(&name) {
                break;
            }
            at = defs[&name].as_object().map(without_null);
            names.push(name);
        }
        names
    }

    /// The type of `$defs` that a `$ref` names, if it names one.
    fn definition(reference: &Value) -> Option<&str> {
        let name = reference.as_str()?.strip_prefix("#/$defs/")?;
        (!name.is_empty()).then_some(name)
    }

    /// `schema` without `null`, which TOML has none of: out of a list of
    /// types, out of the choices of `anyOf` and `oneOf`, where a choice
    /// that is left alone takes their place, with what the schema says
    /// beside them winning, and as a default.
    fn without_null(schema: &Map<String, Value>) -> Map<String, Value> {
        let mut schema = schema.clone();
        let nullable = |kind: &&mut Value| {
            let kinds = kind.as_array();
            kinds.is_some_and(|kinds| kinds.iter().any(|each| each == "null"))
        };
        if let Some(Value::Array(types)) = schema.get_mut("type").filter(nullable) {
            types.retain(|kind| kind != "null");
            if let [kind] = types.as_mut_slice() {
                let kind = kind.take();
                schema.insert("type".to_owned(), kind);
            }
        }
        if schema.get("default").is_some_and(Value::is_null) {
            schema.remove("default");
        }
        for key in ["anyOf", "oneOf"] {
            let Some(Value::Array(choices)) = schema.get_mut(key) else {
                continue;
            };
            if !choices.iter().any(is_null) {
                continue;
            }
            choices.retain(|choice| !is_null(choice));
            if let [choice] = choices.as_slice() {
                let choice = choice.as_object().map(without_null).unwrap_or_default();
                schema.remove(key);
                schema = choice.into_iter().chain(schema).collect();
            }
        }
        schema
    }

    /// Whether `schema` says `null`, and nothing else.
    fn is_null(schema: &Value) -> bool {
        let kind = &schema["type"];
        schema.is_object()
            && (kind == "null" || kind.as_array().is_some_and(|kinds| kinds == &["null"]))
    }

    /// Whether `schema` is a table with keys of its own.
    fn is_table(schema: &Map<String, Value>) -> bool {
        schema.get("properties").is_some_and(Value::is_object)
    }

    /// Whether `schema` is an array.
    fn is_array(schema: &Map<String, Value>) -> bool {
        schema.get("type").is_some_and(|kind| kind == "array")
    }

    /// The keys of a table, each with its schema.
    fn properties(table: &Map<String, Value>) -> impl Iterator<Item = (&String, &Value)> {
        let properties = table.get("properties").and_then(Value::as_object);
        properties.into_iter().flatten()
    }

    /// Whether `key` is a bare key of TOML, of letters, digits, `_` and
    /// `-`, as a name is made of.
    fn is_bare(key: &str) -> bool {
        let bare = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
        !key.is_empty() && key.bytes().all(bare)
    }

    /// The name of `key` in the section at `path`: `server.listen`.
    fn join(path: &str, key: &str) -> String {
        if path.is_empty() {
            key.to_owned()
        } else {
            format!("{path}.{key}")
        }
    }

    /// The name of a section in its heading: `[server]`, or `[[job]]` for
    /// the table of an array of tables.
    fn section_name(name: &str, array: bool) -> String {
        if array {
            format!("[[{name}]]")
        } else {
            format!("[{name}]")
        }
    }

    /// Where a table is, for a message: its section's name, or the top.
    fn table_name(path: &str, array: bool) -> String {
        if path.is_empty() {
            "the top".to_owned()
        } else {
            section_name(path, array)
        }
    }

    /// Fails on a configuration that the site refuses, saying `what` it
    /// has.
    fn refuse(what: impl Display) -> ! {
        panic!("the configuration {what}");
    }

    /// The headings of the Markdown of `page`, outside its blocks of code,
    /// each with its level and its text.
    fn headings(page: &str) -> Vec<(usize, &str)> {
        let mut code = false;
        let mut headings = Vec::new();
        for line in page.lines() {
            if line.starts_with("```") || line.starts_with("~~~") {
                code = !code;
                continue;
            }
            let text = line.trim_start_matches('#');
            let level = line.len() - text.len();
            match text.strip_prefix(' ') {
                Some(text) if !code && (1..=6).contains(&level) => {
                    headings.push((level, text.trim()));
                }
                _ => {}
            }
        }
        headings
    }

    /// The names in backticks of the headings of `page` of `level`, each
    /// with the number of headings that it has.
    fn named_headings(page: &str, level: usize) -> BTreeMap<String, usize> {
        let mut named = BTreeMap::new();
        let texts = headings(page)
            .into_iter()
            .filter(|&(heading_level, _)| heading_level == level)
            .filter_map(|(_, text)| text.strip_prefix('`')?.strip_suffix('`'));
        for text in texts {
            *named.entry(text.to_owned()).or_insert(0) += 1;
        }
        named
    }

    /// The anchor that GitHub gives a heading with the text `text`: in
    /// lower case, with a hyphen for each space and without the characters
    /// other than letters, digits, hyphens and underscores.
    fn anchor(text: &str) -> String {
        text.to_lowercase()
            .chars()
            .filter(|&c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
            .map(|c| if c == ' ' { '-' } else { c })
            .collect()
    }

    /// The anchors that GitHub gives the headings of `page`: the anchor of
    /// the text of each, with `-1`, `-2` and so on after one that a heading
    /// before it has.
    fn anchors(page: &str) -> BTreeSet<String> {
        let mut anchors = BTreeSet::new();
        for (_, text) in headings(page) {
            let anchor = anchor(text);
            let (mut unique, mut repeats) = (anchor.clone(), 0);
            while anchors.contains(&unique) {
                repeats += 1;
                unique = format!("{anchor}-{repeats}");
            }
            anchors.insert(unique);
        }
        anchors
    }

    mod tests {
        use serde_json::json;

        use super::*;

        const PAGE: &str = "# Usage\n\
            \n\
            ## The command line and the environment\n\
            \n\
            ```sh\n\
            # Not a heading\n\
            ```\n\
            \n\
            ## `[server]`\n\
            \n\
            ### `server.listen_address`\n\
            \n\
            ## Examples\n\
            \n\
            ## Examples\n\
            \n\
            #Not a heading either\n";

        /// The page of [`configuration`], with a heading for each of its
        /// sections and settings.
        const GUIDE: &str = "# Configuration\n\
            \n\
            ## The top level\n\
            \n\
            ### `ovens`\n\
            ### `greeting`\n\
            ### `preheat`\n\
            \n\
            ## `[pantry]`\n\
            \n\
            ### `pantry.shelf`\n\
            ### `pantry.chilled`\n\
            \n\
            ## `[supplier.<name>]`\n\
            \n\
            ### `supplier.<name>.phone`\n\
            ### `supplier.<name>.tags`\n\
            \n\
            ## `[supplier.<name>.delivery]`\n\
            \n\
            ### `supplier.<name>.delivery.weekday`\n\
            \n\
            ## `[[recipe]]`\n\
            \n\
            ### `recipe.title`\n\
            \n\
            ## `[[recipe.stage]]`\n\
            \n\
            ### `recipe.stage.note`\n\
            ### `recipe.stage.kind`\n\
            \n\
            With `kind = \"mix\"` or `kind = \"bake\"`:\n\
            \n\
            ### `recipe.stage.minutes`\n\
            \n\
            With `kind = \"mix\"`:\n\
            \n\
            ### `recipe.stage.speed`\n\
            \n\
            With `kind = \"bake\"`:\n\
            \n\
            ### `recipe.stage.heat`\n\
            \n\
            ## `[cellar.climate]`\n\
            \n\
            ### `cellar.climate.humidity`\n\
            \n\
            ## `[[tray]]`\n\
            \n\
            ## `[tray.dimensions]`\n\
            \n\
            ### `tray.dimensions.width`\n\
            \n\
            ## Examples\n\
            \n\
            ```toml\n\
            ## `[cellar]`\n\
            ```\n";

        /// A table whose keys are strings.
        fn table(keys: &[&str]) -> Value {
            let string = json!({"type": "string"});
            let keys = keys.iter().map(|&key| (key.to_owned(), string.clone()));
            let properties: Map<String, Value> = keys.collect();
            json!({"type": "object", "properties": properties})
        }

        /// A variant of a table, as serde's internally tagged enum has it:
        /// its tag `kind` is `value`.
        fn variant(value: &str, keys: &[&str]) -> Value {
            let mut variant = table(keys);
            variant["properties"]["kind"] = json!({"type": "string", "const": value});
            variant["required"] = json!(["kind"]);
            variant
        }

        /// A table with the variants `choices`.
        fn variants(choices: Value) -> Value {
            json!({"type": "object", "oneOf": choices})
        }

        /// The configuration whose top has the keys `properties`.
        fn top(properties: Value) -> Value {
            json!({"type": "object", "properties": properties})
        }

        /// A configuration with a named table, with a table in its entries,
        /// arrays of tables, one in another, variants, a `$ref` to a table
        /// and to a value, keys that may be null, and tables without a
        /// setting of their own.
        fn configuration() -> Value {
            let stage = json!({
                "type": "object",
                "properties": {"note": {"type": "string"}},
                "oneOf": [
                    variant("mix", &["minutes", "speed"]),
                    variant("bake", &["minutes", "heat"]),
                    variant("rest", &[]),
                ],
            });
            let tags = json!({"type": "object", "additionalProperties": {"type": "string"}});
            let tray = top(json!({"dimensions": table(&["width"])}));
            json!({
                "type": "object",
                "properties": {
                    "ovens": {"type": "integer", "minimum": 1, "default": 2},
                    "greeting": {"type": ["string", "null"], "default": null},
                    "preheat": {"$ref": "#/$defs/span", "default": "10m"},
                    "pantry": {
                        "anyOf": [{"$ref": "#/$defs/Pantry"}, {"type": "null"}],
                        "description": "Where the flour is kept.",
                    },
                    "supplier": {
                        "type": "object",
                        "additionalProperties": {
                            "type": "object",
                            "properties": {
                                "phone": {"type": "string"},
                                "tags": tags,
                                "delivery": table(&["weekday"]),
                            },
                            "required": ["phone"],
                        },
                    },
                    "recipe": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": {"type": "string"},
                                "stage": {"type": "array", "items": {"$ref": "#/$defs/Stage"}},
                            },
                        },
                    },
                    "cellar": top(json!({"climate": table(&["humidity"])})),
                    "tray": {"type": "array", "items": tray},
                },
                "$defs": {
                    "span": {"type": "string", "description": "A span of time, as in `\"10m\"`."},
                    "Pantry": table(&["shelf", "chilled"]),
                    "Stage": stage,
                },
            })
        }

        #[test]
        fn makes_the_anchors_of_the_headings_as_github_does() {
            let anchors: Vec<String> = anchors(PAGE).into_iter().collect();
            assert_eq!(
                anchors,
                [
                    "examples",
                    "examples-1",
                    "server",
                    "serverlisten_address",
                    "the-command-line-and-the-environment",
                    "usage",
                ]
            );
        }

        #[test]
        fn finds_the_headings_of_the_settings_and_the_sections() {
            assert_eq!(
                named_headings(PAGE, 3),
                BTreeMap::from([("server.listen_address".to_owned(), 1)])
            );
            assert_eq!(
                named_headings(PAGE, 2),
                BTreeMap::from([("[server]".to_owned(), 1)])
            );
        }

        #[test]
        fn names_the_settings_and_the_sections_of_each_construct() {
            let mut names = Vec::new();
            for section in sections(&configuration()) {
                if !section.name.is_empty() {
                    names.push(section_name(&section.name, section.array));
                }
                names.extend(section.settings);
                names.extend(section.variants);
            }
            assert_eq!(
                names,
                [
                    "greeting",
                    "ovens",
                    "preheat",
                    "[cellar.climate]",
                    "cellar.climate.humidity",
                    "[pantry]",
                    "pantry.chilled",
                    "pantry.shelf",
                    "[[recipe]]",
                    "recipe.title",
                    "[[recipe.stage]]",
                    "recipe.stage.note",
                    "recipe.stage.kind",
                    "recipe.stage.minutes",
                    "recipe.stage.speed",
                    "recipe.stage.heat",
                    "[supplier.<name>]",
                    "supplier.<name>.phone",
                    "supplier.<name>.tags",
                    "[supplier.<name>.delivery]",
                    "supplier.<name>.delivery.weekday",
                    "[[tray]]",
                    "[tray.dimensions]",
                    "tray.dimensions.width",
                ]
            );
        }

        #[test]
        fn passes_a_page_with_a_heading_for_each_section_and_setting() {
            assert_documented(&configuration(), "configuration.md", GUIDE);
        }

        #[test]
        #[should_panic(expected = "configuration.md leaves out [\"recipe.stage.heat\"], names []")]
        fn fails_a_page_that_leaves_out_a_setting() {
            let page = GUIDE.replace("### `recipe.stage.heat`\n", "");
            assert_documented(&configuration(), "configuration.md", &page);
        }

        #[test]
        #[should_panic(expected = "names [\"[cellar]\"], which the code doesn't have")]
        fn fails_a_page_with_a_heading_for_a_table_without_a_setting_of_its_own() {
            let page = GUIDE.replace(
                "## `[cellar.climate]`",
                "## `[cellar]`\n## `[cellar.climate]`",
            );
            assert_documented(&configuration(), "configuration.md", &page);
        }

        #[test]
        #[should_panic(expected = "has more than one heading for [\"recipe.stage.minutes\"]")]
        fn fails_a_page_with_two_headings_for_a_setting_of_two_variants() {
            let page = format!("{GUIDE}\n### `recipe.stage.minutes`\n");
            assert_documented(&configuration(), "configuration.md", &page);
        }

        #[test]
        #[should_panic(expected = "the configuration isn't a schema of an object")]
        fn refuses_a_schema_that_isnt_of_a_table() {
            sections(&json!({"type": "string"}));
        }

        #[test]
        #[should_panic(
            expected = "has the key \"spare shelf\" in [pantry], which isn't a bare key of TOML"
        )]
        fn refuses_a_key_that_isnt_a_bare_key_of_toml() {
            sections(&top(json!({"pantry": table(&["spare shelf"])})));
        }

        #[test]
        #[should_panic(
            expected = "the variant kind = \"slow bake\" of [step], whose value isn't a bare key"
        )]
        fn refuses_a_value_of_a_tag_that_isnt_a_bare_key_of_toml() {
            let step = variants(json!([variant("slow bake", &[]), variant("rest", &[])]));
            sections(&top(json!({"step": step})));
        }

        #[test]
        #[should_panic(
            expected = "has jar, which refers to #/definitions/Jar, which isn't a type of its $defs"
        )]
        fn refuses_a_ref_to_what_isnt_a_type_of_its_defs() {
            sections(&top(json!({"jar": {"$ref": "#/definitions/Jar"}})));
        }

        #[test]
        #[should_panic(expected = "has box.inner, which refers to Box in Box")]
        fn refuses_a_type_that_is_in_itself() {
            let mut schema = top(json!({"box": {"$ref": "#/$defs/Box"}}));
            let inner = json!({"anyOf": [{"$ref": "#/$defs/Box"}, {"type": "null"}]});
            let label = json!({"type": "string"});
            let boxed = json!({"type": "object", "properties": {"label": label, "inner": inner}});
            schema["$defs"] = json!({"Box": boxed});
            sections(&schema);
        }

        #[test]
        #[should_panic(expected = "has pantry with allOf, which the site can't show")]
        fn refuses_what_the_site_cant_show() {
            sections(&top(json!({"pantry": {"allOf": [table(&["shelf"])]}})));
        }

        #[test]
        #[should_panic(
            expected = "has window, an array whose items are a list, which the site can't show"
        )]
        fn refuses_an_array_whose_items_are_a_list() {
            let hours = json!([{"type": "integer"}, {"type": "integer"}]);
            sections(&top(json!({"window": {"type": "array", "items": hours}})));
        }

        #[test]
        #[should_panic(expected = "has pantry, which is either a table or a value")]
        fn refuses_a_key_that_is_either_a_table_or_a_value() {
            let pantry = json!({"anyOf": [{"type": "string"}, table(&["shelf"])]});
            sections(&top(json!({"pantry": pantry})));
        }

        #[test]
        #[should_panic(
            expected = "has pantry, whose choices aren't all tables with keys of their own"
        )]
        fn refuses_variants_beside_a_value() {
            let pantry = json!({"oneOf": [table(&["shelf"]), {"type": "string"}]});
            sections(&top(json!({"pantry": pantry})));
        }

        #[test]
        #[should_panic(expected = "has variants in [pantry] without a tag")]
        fn refuses_variants_without_a_tag() {
            let pantry = variants(json!([table(&["shelf"]), table(&["jar"])]));
            sections(&top(json!({"pantry": pantry})));
        }

        #[test]
        #[should_panic(expected = "has variants in [step] with more than one tag: kind, oven")]
        fn refuses_variants_with_more_than_one_tag() {
            let with_oven = |value: &str, oven: &str| {
                let mut each = variant(value, &[]);
                each["properties"]["oven"] = json!({"type": "string", "const": oven});
                each["required"] = json!(["kind", "oven"]);
                each
            };
            let step = variants(json!([with_oven("bake", "top"), with_oven("roast", "low")]));
            sections(&top(json!({"step": step})));
        }

        #[test]
        #[should_panic(
            expected = "has the table step.timer in the variant kind = \"bake\" of [step]"
        )]
        fn refuses_a_variant_with_a_table() {
            let mut bake = variant("bake", &[]);
            bake["properties"]["timer"] = table(&["minutes"]);
            let step = variants(json!([bake, variant("rest", &[])]));
            sections(&top(json!({"step": step})));
        }

        #[test]
        #[should_panic(
            expected = "kind = \"bake\" of [step], which has variants or keys that the file names"
        )]
        fn refuses_a_variant_with_keys_that_the_file_names() {
            let mut bake = variant("bake", &[]);
            bake["additionalProperties"] = table(&["minutes"]);
            let step = variants(json!([bake, variant("rest", &[])]));
            sections(&top(json!({"step": step})));
        }

        #[test]
        #[should_panic(
            expected = "has step.note in [step] and in the variant kind = \"bake\" of [step]"
        )]
        fn refuses_a_key_of_a_table_and_of_its_variant() {
            let mut step = variants(json!([variant("bake", &["note"]), variant("rest", &[])]));
            step["properties"] = json!({"note": {"type": "string"}});
            sections(&top(json!({"step": step})));
        }

        #[test]
        #[should_panic(expected = "has step.kind in [step] and as the tag of its variants")]
        fn refuses_a_key_of_a_table_that_is_its_tag() {
            let mut step = variants(json!([variant("bake", &[]), variant("rest", &[])]));
            step["properties"] = json!({"kind": {"type": "string"}});
            sections(&top(json!({"step": step})));
        }

        #[test]
        #[should_panic(
            expected = "has pantry, a table with keys of its own and keys that the file names"
        )]
        fn refuses_a_table_with_keys_of_its_own_and_keys_that_the_file_names() {
            let mut pantry = table(&["shelf"]);
            pantry["additionalProperties"] = json!({"type": "string"});
            sections(&top(json!({"pantry": pantry})));
        }

        #[test]
        #[should_panic(
            expected = "has rack, an array of arrays of tables, which TOML has no heading for"
        )]
        fn refuses_an_array_of_arrays_of_tables() {
            let row = json!({"type": "array", "items": table(&["width"])});
            sections(&top(json!({"rack": {"type": "array", "items": row}})));
        }

        #[test]
        #[should_panic(expected = "has rack, an array of tables whose keys the file names")]
        fn refuses_an_array_of_tables_whose_keys_the_file_names() {
            let named = json!({"type": "object", "additionalProperties": table(&["width"])});
            sections(&top(json!({"rack": {"type": "array", "items": named}})));
        }

        #[test]
        #[should_panic(
            expected = "has jarlid and jar.lid, whose headings would have the same anchor, jarlid"
        )]
        fn refuses_two_names_whose_headings_would_have_the_same_anchor() {
            let jar = table(&["lid"]);
            sections(&top(json!({"jarlid": {"type": "string"}, "jar": jar})));
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::{Arg, ArgAction, Command};
    use serde_json::{Value, json};

    use super::*;

    fn parse(reference: &Reference) -> Value {
        serde_json::from_str(&reference.to_json()).unwrap()
    }

    fn command_line(command: Command) -> Value {
        parse(&Reference::new("tool").command_line(command))["command_line"].take()
    }

    #[test]
    fn has_only_the_parts_that_it_is_given() {
        assert_eq!(
            parse(&Reference::new("tool")),
            json!({"format": FORMAT, "name": "tool"})
        );
        let reference = Reference::new("tool")
            .command_line(Command::new("tool"))
            .table(Table::new("functions", "Script functions", "Function"))
            .guide(Part::CommandLine, "usage.md");
        let reference = parse(&reference);
        let members: Vec<&str> = reference
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            ["command_line", "format", "guides", "name", "tables"]
        );
    }

    #[test]
    fn writes_the_members_of_each_object_in_the_order_of_their_names() {
        let text = Reference::new("tool")
            .environment([Variable::new("TOOL_HOME", "Where it keeps its state").default("~")])
            .to_json();
        let order = ["\"default\"", "\"help\"", "\"name\": \"TOOL_HOME\""];
        let at: Vec<usize> = order
            .iter()
            .map(|member| text.find(member).unwrap())
            .collect();
        assert!(at.is_sorted(), "{text}");
        assert!(text.find("\"environment\"") < text.find("\"format\""));
        assert!(text.ends_with("}\n"));
    }

    #[test]
    fn writes_the_subcommands_as_a_tree() {
        let command = Command::new("tool")
            .about("Manages a thing")
            .version("1.0")
            .propagate_version(true)
            .arg(
                Arg::new("verbose")
                    .short('v')
                    .long("verbose")
                    .action(ArgAction::Count)
                    .global(true)
                    .help("Logs more"),
            )
            .subcommand(
                Command::new("check")
                    .about("Checks files")
                    .arg(
                        Arg::new("strict")
                            .long("strict")
                            .action(ArgAction::SetTrue)
                            .help("Fails on a warning"),
                    )
                    .arg(
                        Arg::new("files")
                            .required(true)
                            .num_args(1..)
                            .help("The files"),
                    ),
            )
            .subcommand(
                Command::new("key")
                    .about("Manages keys")
                    .arg(
                        Arg::new("store")
                            .long("store")
                            .value_name("DIR")
                            .global(true)
                            .help("Where the keys are"),
                    )
                    .subcommand(
                        Command::new("add")
                            .about("Adds a key")
                            .arg(Arg::new("file").long("file").value_name("FILE")),
                    )
                    .subcommand(Command::new("list").about("Lists the keys")),
            )
            .subcommand(Command::new("debug").hide(true));
        let help = json!({"long": "help", "short": "h", "help": "Print help"});
        let version = json!({"long": "version", "short": "V", "help": "Print version"});
        assert_eq!(
            command_line(command),
            json!({
                "name": "tool",
                "about": "Manages a thing",
                "arguments": [
                    {"long": "verbose", "short": "v", "global": true, "help": "Logs more"},
                    help,
                    version,
                ],
                "subcommands": [
                    {
                        "name": "check",
                        "about": "Checks files",
                        "arguments": [
                            {"value_name": "FILES", "required": true, "help": "The files"},
                            {"long": "strict", "help": "Fails on a warning"},
                        ],
                    },
                    {
                        "name": "key",
                        "about": "Manages keys",
                        "arguments": [
                            {
                                "long": "store",
                                "value_name": "DIR",
                                "global": true,
                                "help": "Where the keys are",
                            },
                        ],
                        "subcommands": [
                            {
                                "name": "add",
                                "about": "Adds a key",
                                "arguments": [{"long": "file", "value_name": "FILE"}],
                            },
                            {"name": "list", "about": "Lists the keys", "arguments": []},
                        ],
                    },
                ],
            })
        );
    }

    #[test]
    fn writes_a_default_value_as_a_string_and_several_as_a_list() {
        let command = Command::new("tool")
            .disable_help_flag(true)
            .arg(Arg::new("mode").long("mode").default_value("fast"))
            .arg(
                Arg::new("zone")
                    .long("zone")
                    .action(ArgAction::Append)
                    .default_values(["a.example", "b.example"]),
            );
        assert_eq!(
            command_line(command)["arguments"],
            json!([
                {"long": "mode", "value_name": "MODE", "default": "fast"},
                {"long": "zone", "value_name": "ZONE", "default": ["a.example", "b.example"]},
            ])
        );
    }

    #[test]
    fn writes_the_environment_the_metrics_and_the_guides() {
        let reference = Reference::new("tool")
            .environment([
                Variable::new("TOOL_LOG", "Which events are logged").default("info"),
                Variable::new("TOOL_TOKEN", "The token of the API"),
            ])
            .metrics([
                Metric::counter("tool_runs_total", "The runs.").labels(["result"]),
                Metric::histogram("tool_run_seconds", "How long a run takes.", [0.5, 1.0]),
            ])
            .guide(Part::Environment, "usage.md#environment")
            .guide(Part::Metrics, "operating.md#metrics");
        let reference = parse(&reference);
        assert_eq!(
            reference["environment"],
            json!([
                {"name": "TOOL_LOG", "help": "Which events are logged", "default": "info"},
                {"name": "TOOL_TOKEN", "help": "The token of the API"},
            ])
        );
        assert_eq!(
            reference["metrics"],
            json!([
                {"name": "tool_runs_total", "type": "counter", "labels": ["result"], "help": "The runs."},
                {
                    "name": "tool_run_seconds",
                    "type": "histogram",
                    "labels": [],
                    "help": "How long a run takes.",
                    "buckets": [0.5, 1.0],
                },
            ])
        );
        assert_eq!(
            reference["guides"],
            json!({"environment": "usage.md#environment", "metrics": "operating.md#metrics"})
        );
    }

    #[test]
    fn writes_a_table() {
        let table = Table::new("functions", "Script functions", "Function")
            .description("What a script can call")
            .guide("scripting.md#functions")
            .code_column("signature", "Signature")
            .column("summary", "Summary")
            .rows([
                Row::new("a")
                    .cell("signature", "a(name, address)")
                    .lines("summary", ["An `A` record.", "Its name is relative."]),
                Row::new("now"),
            ]);
        let reference = parse(&Reference::new("tool").table(table));
        assert_eq!(
            reference["tables"],
            json!([{
                "id": "functions",
                "title": "Script functions",
                "description": "What a script can call",
                "guide": "scripting.md#functions",
                "name_title": "Function",
                "columns": [
                    {"id": "signature", "title": "Signature", "code": true},
                    {"id": "summary", "title": "Summary"},
                ],
                "rows": [
                    {
                        "name": "a",
                        "cells": {
                            "signature": "a(name, address)",
                            "summary": ["An `A` record.", "Its name is relative."],
                        },
                    },
                    {"name": "now", "cells": {}},
                ],
            }])
        );
    }

    #[test]
    #[should_panic(expected = "a table can't have the id \"metrics\"")]
    fn refuses_a_table_with_the_path_of_a_part() {
        Reference::new("tool")
            .table(Table::new("metrics", "Metrics", "Metric"))
            .to_json();
    }

    #[test]
    #[should_panic(expected = "which it doesn't have")]
    fn refuses_a_cell_in_a_column_that_the_table_doesnt_have() {
        let row = Row::new("a").cell("summary", "An `A` record.");
        let table = Table::new("functions", "Script functions", "Function").rows([row]);
        Reference::new("tool").table(table).to_json();
    }
}
