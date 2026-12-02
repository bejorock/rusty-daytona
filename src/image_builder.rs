//! Bounded image declarations. Rendering does not validate Docker syntax,
//! establish containment, or submit a build. Unix local sources are metadata-only
//! declarations until explicitly packed.
use crate::Error;
use std::collections::HashSet;
use std::fmt;

const LIMIT: usize = 65_536;

#[cfg(test)]
thread_local! {
    static SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ENV_STATS: std::cell::Cell<EnvStats> = const { std::cell::Cell::new(EnvStats::new()) };
}
// Test-only observation of allocations and validation stages in the public operation.
// HashSet capacity counts borrowed &str slots, not copies of caller strings.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
struct EnvStats {
    writer_capacity: usize,
    set_capacity: usize,
    entries: usize,
    overflow_at_entry: bool,
    name_failed: bool,
    value_failed: bool,
    duplicate_checked: bool,
    escape_checked: bool,
    append_reached: bool,
    run_validated: usize,
    run_failed: bool,
}
#[cfg(test)]
impl EnvStats {
    const fn new() -> Self {
        Self {
            writer_capacity: 0,
            set_capacity: 0,
            entries: 0,
            overflow_at_entry: false,
            name_failed: false,
            value_failed: false,
            duplicate_checked: false,
            escape_checked: false,
            append_reached: false,
            run_validated: 0,
            run_failed: false,
        }
    }
}
#[cfg(test)]
fn env_stats(f: impl FnOnce(&mut EnvStats)) {
    ENV_STATS.with(|cell| {
        let mut stats = cell.get();
        f(&mut stats);
        cell.set(stats);
    });
}
#[cfg(test)]
fn record_scan() {
    SCANS.with(|count| count.set(count.get() + 1));
}
fn invalid<T>() -> Result<T, Error> {
    Err(Error::InvalidConfig)
}
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
fn go_space(c: char) -> bool {
    c.is_whitespace()
}
fn directive_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ')
}
fn strip(s: &str) -> &str {
    s.trim_matches(py_space)
}
fn required(s: &str) -> Result<&str, Error> {
    if strip(s).is_empty() {
        invalid()
    } else {
        Ok(s)
    }
}
fn control(c: char) -> bool {
    c <= '\u{1f}' || c == '\u{7f}'
}
fn raw(s: &str) -> Result<&str, Error> {
    let s = strip(required(s)?);
    if s.chars().any(control) || s.ends_with('\\') {
        invalid()
    } else {
        Ok(s)
    }
}
fn env_name(s: &str) -> Result<&str, Error> {
    let s = strip(required(s)?);
    if s.chars().any(|c| c == '=' || py_space(c) || control(c)) {
        invalid()
    } else {
        Ok(s)
    }
}
fn env_value(s: &str) -> Result<&str, Error> {
    required(s)?;
    if s.chars().any(control) {
        invalid()
    } else {
        Ok(s)
    }
}

// At most LIMIT bytes are retained, even if inputs or generated output are huge.
struct Writer {
    text: String,
    overflow: bool,
}
impl Writer {
    fn new() -> Self {
        Self {
            text: String::new(),
            overflow: false,
        }
    }
    fn push(&mut self, s: &str) {
        if self.overflow {
            return;
        }
        if s.len() > LIMIT - self.text.len() {
            self.overflow = true;
        } else {
            self.text.push_str(s);
        }
    }
    fn ch(&mut self, c: char) {
        let mut buf = [0; 4];
        self.push(c.encode_utf8(&mut buf));
    }
    fn json(&mut self, s: &str, env: bool) {
        self.push("\"");
        for c in s.chars() {
            match c {
                '"' => self.push("\\\""),
                '\\' => self.push("\\\\"),
                '$' if env => self.push("\\$"),
                '\x08' => self.push("\\b"),
                '\t' => self.push("\\t"),
                '\n' => self.push("\\n"),
                '\x0c' => self.push("\\f"),
                '\r' => self.push("\\r"),
                c if c <= '\u{1f}' => {
                    const HEX: &[u8] = b"0123456789abcdef";
                    self.push("\\u00");
                    self.ch(HEX[(c as usize) >> 4] as char);
                    self.ch(HEX[(c as usize) & 15] as char);
                }
                c => self.ch(c),
            }
        }
        self.push("\"");
    }
    fn shell(&mut self, s: &str) {
        if s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
        {
            self.push(s);
            return;
        }
        self.push("'");
        for part in s.split_inclusive('\'') {
            if let Some(before) = part.strip_suffix('\'') {
                self.push(before);
                self.push("'\"'\"'");
            } else {
                self.push(part);
            }
        }
        self.push("'");
    }
}

fn directive(line: &str) -> Option<(&str, &str)> {
    let n = line.bytes().take_while(u8::is_ascii_alphanumeric).count();
    if n == 0 || !line.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let rest = line[n..]
        .trim_start_matches(directive_space)
        .strip_prefix('=')?;
    if rest.is_empty() || rest.contains('\n') {
        return None;
    }
    let value = rest.trim_matches(directive_space);
    Some((
        &line[..n],
        if value.is_empty() {
            &rest[rest.len() - 1..]
        } else {
            value
        },
    ))
}
fn escape(base: &str) -> &str {
    #[cfg(test)]
    record_scan();
    let mut seen = 0u8;
    let mut result = "\\";
    for (i, line) in base.split('\n').enumerate() {
        let line = if i == 0 {
            line.strip_prefix('\u{feff}').unwrap_or(line)
        } else {
            line
        };
        let line = line
            .trim_end_matches(['\r', '\n'])
            .trim_start_matches(go_space);
        let Some(line) = line.strip_prefix('#') else {
            break;
        };
        let Some((name, value)) = directive(line.trim_start_matches(go_space)) else {
            break;
        };
        let bit = if name.eq_ignore_ascii_case("syntax") {
            1
        } else if name.eq_ignore_ascii_case("escape") {
            2
        } else if name.eq_ignore_ascii_case("check") {
            4
        } else {
            break;
        };
        if seen & bit != 0 {
            break;
        }
        seen |= bit;
        if bit == 2 {
            result = value;
        }
    }
    result
}
fn continuation(base: &str, esc: &str) -> bool {
    #[cfg(test)]
    record_scan();
    if esc != "\\" && esc != "`" {
        return false;
    }
    let mut pending = false;
    let mut carried = false;
    for (i, raw) in base.split('\n').enumerate() {
        let line = if i == 0 {
            raw.strip_prefix('\u{feff}').unwrap_or(raw)
        } else {
            raw
        };
        let line = line.trim_end_matches(['\r', '\n']);
        let stripped = line.trim_start_matches(go_space);
        if stripped.starts_with('#') || (pending && stripped.is_empty()) {
            continue;
        }
        let text = (if pending { line } else { stripped }).trim_end_matches([' ', '\t']);
        let matched = text.ends_with(esc) && !text[..text.len() - 1].ends_with(esc);
        let added = if matched {
            &text[..text.len() - 1]
        } else {
            text
        };
        carried = (carried && pending) || !added.trim_matches(go_space).is_empty();
        pending = matched;
    }
    pending && carried
}

/// A bounded, no-files declaration. Clone to branch fluent chains.
#[derive(Clone)]
pub struct ImageBuilder {
    registry: Option<String>,
    base: String,
    steps: String,
    backslash: bool,
    backtick: bool,
    pending: bool,
    #[cfg(unix)]
    local_sources: Vec<crate::directory_context::builder_source::LocalSource>,
}
impl fmt::Debug for ImageBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageBuilder { [REDACTED] }")
    }
}
impl ImageBuilder {
    pub fn from_registry(reference: &str) -> Result<Self, Error> {
        let reference = raw(reference)?;
        if reference.len() > LIMIT - 6 {
            return invalid();
        }
        Ok(Self {
            registry: Some(reference.to_owned()),
            base: format!("FROM {reference}"),
            steps: String::new(),
            backslash: true,
            backtick: false,
            pending: false,
            #[cfg(unix)]
            local_sources: Vec::new(),
        })
    }
    pub fn from_dockerfile(content: &str) -> Result<Self, Error> {
        let content = strip(required(content)?);
        if content.len() >= LIMIT {
            return invalid();
        }
        let e = escape(content);
        Ok(Self {
            registry: None,
            base: content.to_owned(),
            steps: String::new(),
            backslash: e == "\\",
            backtick: e == "`",
            pending: continuation(content, e),
            #[cfg(unix)]
            local_sources: Vec::new(),
        })
    }
    pub fn debian_slim(python_version: Option<&str>) -> Result<Self, Error> {
        let version = python_version.map(strip).unwrap_or("3.13");
        if !["3.10", "3.11", "3.12", "3.13", "3.14"].contains(&version) {
            return invalid();
        }
        Self::from_registry(&format!("python:{version}-slim-bookworm"))?.run_commands(&[
            "apt-get update",
            "apt-get install -y gcc gfortran build-essential",
            "pip install --upgrade pip",
            "echo 'debconf debconf/frontend select Noninteractive' | debconf-set-selections",
        ])
    }
    fn raw_step<'a>(&self, input: &'a str) -> Result<&'a str, Error> {
        let value = raw(input)?;
        if self.backtick && value.ends_with('`') && !value.ends_with("``") {
            invalid()
        } else {
            Ok(value)
        }
    }
    // A writer contains complete newline-prefixed steps. Check before retaining.
    fn append(mut self, w: Writer) -> Result<Self, Error> {
        if self.pending && (!self.steps.is_empty() || !w.text.is_empty() || w.overflow) {
            return invalid();
        }
        if w.overflow
            || self
                .base
                .len()
                .checked_add(self.steps.len())
                .and_then(|n| n.checked_add(w.text.len()))
                .and_then(|n| n.checked_add(1))
                .is_none_or(|n| n > LIMIT)
        {
            return invalid();
        }
        self.steps.push_str(&w.text);
        Ok(self)
    }
    pub fn run_commands(self, commands: &[&str]) -> Result<Self, Error> {
        if commands.is_empty() {
            return invalid();
        }
        let mut w = Writer::new();
        for command in commands {
            let c = self.raw_step(command);
            #[cfg(test)]
            env_stats(|s| {
                s.run_validated += 1;
                s.run_failed |= c.is_err();
            });
            let c = c?;
            w.push("\nRUN ");
            w.push(c);
        }
        self.append(w)
    }
    pub fn pip_install(self, packages: &[&str]) -> Result<Self, Error> {
        if packages.is_empty() {
            return invalid();
        }
        let mut w = Writer::new();
        w.push("\nRUN python -m pip install ");
        for (i, p) in packages.iter().enumerate() {
            let p = raw(p)?;
            if i != 0 {
                w.push(" ");
            }
            w.shell(p);
        }
        // Quoted shell output can only end in a backtick when unquoted, but
        // backtick is not in shlex's safe set and therefore always quoted.
        self.append(w)
    }
    pub fn env(self, name: &str, value: &str) -> Result<Self, Error> {
        self.env_many(&[(name, value)])
    }
    pub fn env_many(self, values: &[(&str, &str)]) -> Result<Self, Error> {
        let mut w = Writer::new();
        // Track names only while the rendered result remains within the cap.
        // Once overflowed, the operation necessarily fails, but continue all
        // borrowed validation to preserve late-input precedence.
        let mut seen = HashSet::new();
        let mut duplicate = false;
        for &(name, value) in values {
            #[cfg(test)]
            env_stats(|s| {
                s.entries += 1;
                s.overflow_at_entry |= w.overflow;
            });
            let name = env_name(name);
            #[cfg(test)]
            env_stats(|s| s.name_failed |= name.is_err());
            let name = name?;
            let value = env_value(value);
            #[cfg(test)]
            env_stats(|s| s.value_failed |= value.is_err());
            let value = value?;
            if !w.overflow && !seen.insert(name) {
                duplicate = true;
            }
            w.push("\nENV ");
            w.push(name);
            w.push("=");
            w.json(value, true);
            #[cfg(test)]
            env_stats(|s| {
                s.writer_capacity = s.writer_capacity.max(w.text.capacity());
                s.set_capacity = s.set_capacity.max(seen.capacity());
            });
        }
        #[cfg(test)]
        env_stats(|s| s.duplicate_checked = true);
        if duplicate {
            return invalid();
        }
        #[cfg(test)]
        env_stats(|s| s.escape_checked = true);
        if !self.backslash {
            return invalid();
        }
        #[cfg(test)]
        env_stats(|s| s.append_reached = true);
        self.append(w)
    }
    pub fn workdir(self, path: &str) -> Result<Self, Error> {
        self.single_raw("WORKDIR", path)
    }
    pub fn user(self, name: &str) -> Result<Self, Error> {
        self.single_raw("USER", name)
    }
    fn single_raw(self, op: &str, value: &str) -> Result<Self, Error> {
        let value = self.raw_step(value)?;
        let mut w = Writer::new();
        w.push("\n");
        w.push(op);
        w.push(" ");
        w.push(value);
        self.append(w)
    }
    pub fn cmd(self, args: &[&str]) -> Result<Self, Error> {
        self.json_command("CMD", args)
    }
    pub fn entrypoint(self, args: &[&str]) -> Result<Self, Error> {
        self.json_command("ENTRYPOINT", args)
    }
    fn json_command(self, op: &str, args: &[&str]) -> Result<Self, Error> {
        if args.is_empty() {
            return invalid();
        }
        let mut w = Writer::new();
        w.push("\n");
        w.push(op);
        w.push(" [");
        for (i, arg) in args.iter().enumerate() {
            required(arg)?;
            if i != 0 {
                w.push(", ");
            }
            w.json(arg, false);
        }
        w.push("]");
        self.append(w)
    }
    /// Declare a local regular file for an explicitly packed build context.
    /// The declaration records metadata only; it does not upload or read contents.
    #[cfg(unix)]
    pub fn add_local_file(
        self,
        local_path: &std::path::Path,
        remote_path: &str,
    ) -> Result<Self, Error> {
        self.add_local(local_path, remote_path, false)
    }

    /// Declare a requirements file and a subsequent pip install instruction.
    ///
    /// Requirements are trusted inputs: packages, indexes, and dependencies can
    /// change. This only renders declarations; it does not inspect requirements
    /// contents or supply referenced files, run pip, or guarantee installation,
    /// reproducibility, or BuildKit acceptance. Pack and inspect the context
    /// explicitly before choosing to submit it.
    #[cfg(unix)]
    pub fn pip_install_from_requirements(
        self,
        requirements_txt: &std::path::Path,
    ) -> Result<Self, Error> {
        self.add_local_file(requirements_txt, "/.requirements.txt")?
            .run_commands(&["python -m pip install -r /.requirements.txt"])
    }

    /// Declare a local directory for an explicitly packed build context.
    #[cfg(unix)]
    pub fn add_local_dir(
        self,
        local_path: &std::path::Path,
        remote_path: &str,
    ) -> Result<Self, Error> {
        self.add_local(local_path, remote_path, true)
    }

    #[cfg(unix)]
    fn add_local(
        mut self,
        local_path: &std::path::Path,
        remote_path: &str,
        directory: bool,
    ) -> Result<Self, Error> {
        use crate::directory_context::builder_source::{archive_path, LocalSource};
        if !self.backslash || self.pending {
            return invalid();
        }
        if self.local_sources.len() >= 64 {
            return Err(Error::ResponseTooLarge);
        }
        let source = LocalSource::new(local_path, directory)?;
        let remote = raw(remote_path)?;
        let mut destination = Writer::new();
        destination.push(remote);
        if !directory && remote.ends_with('/') {
            for c in source.basename().chars() {
                if matches!(c, '\\' | '$' | '\'' | '"') {
                    destination.ch('\\');
                }
                destination.ch(c);
            }
        }
        if destination.overflow {
            return invalid();
        }
        let mut w = Writer::new();
        w.push("\nCOPY [");
        w.json(
            &archive_path(
                self.local_sources.len() + 1,
                source.basename(),
                source.is_directory(),
            ),
            false,
        );
        w.push(", ");
        w.json(&destination.text, false);
        w.push("]");
        self = self.append(w)?;
        self.local_sources.push(source);
        Ok(self)
    }

    /// Pack the generated Dockerfile and declared local sources in memory.
    /// No upload is performed, and source identity is not a snapshot guarantee.
    #[cfg(unix)]
    pub fn pack_local_context(&self) -> Result<bytes::Bytes, Error> {
        crate::directory_context::builder_archive::pack(&self.to_dockerfile(), &self.local_sources)
    }

    pub(crate) fn has_local_sources(&self) -> bool {
        #[cfg(unix)]
        {
            !self.local_sources.is_empty()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Explicitly reveal the declaration, with one final LF.
    pub fn to_dockerfile(&self) -> String {
        let mut output = String::with_capacity(self.base.len() + self.steps.len() + 1);
        output.push_str(&self.base);
        output.push_str(&self.steps);
        output.push('\n');
        output
    }
    pub(crate) fn bare_registry_ref(&self) -> Option<&str> {
        if self.steps.is_empty() {
            self.registry.as_deref()
        } else {
            None
        }
    }
}

#[cfg(test)]
#[path = "image_builder_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "image_builder_copy_tests.rs"]
mod copy_tests;

#[cfg(all(test, unix))]
#[path = "image_builder_requirements_render_tests.rs"]
mod requirements_render_tests;

#[cfg(all(test, unix))]
#[path = "image_builder_requirements_bounds_tests.rs"]
mod requirements_bounds_tests;

#[cfg(all(test, unix))]
#[path = "image_builder_requirements_archive_tests.rs"]
mod requirements_archive_tests;

#[cfg(all(test, unix))]
#[path = "image_builder_requirements_inline_tests.rs"]
mod requirements_inline_tests;
