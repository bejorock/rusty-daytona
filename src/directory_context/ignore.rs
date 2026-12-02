//! Bounded, deliberately partial Dockerignore matching. Unsupported syntax is
//! rejected eagerly; conservative reinclude detection may visit extra folders.
use crate::Error;

#[path = "ignore_class.rs"]
mod class;
#[path = "ignore_escape.rs"]
mod escape;

const MAX_BYTES: usize = 65_536;
const MAX_RULES: usize = 256;
const MAX_RULE_BYTES: usize = 512;
const MAX_WORK: usize = 16_777_216;

#[derive(Clone)]
enum Token {
    Literal(char),
    Class(class::CharacterClass),
    One,
    Star,
    Directories,
    AnyTail,
}

enum Matcher {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Program(Vec<Token>),
}

struct Rule {
    exclusion: bool,
    matcher: Matcher,
}

pub(super) struct Ignore {
    rules: Vec<Rule>,
    any_negation: bool,
    work: usize,
}

fn go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

// Go slash path cleaning, including collapsed leading double slash.
fn clean(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if !absolute => parts.push(part),
            ".." => (),
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_owned()
    } else {
        joined
    }
}

fn compile(text: &str) -> Result<Matcher, Error> {
    if text.contains('\u{feff}') {
        return Err(Error::InvalidConfig);
    }
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0;
    let mut wildcard = false;
    let mut grammar = false;
    while at < chars.len() {
        match chars[at] {
            '[' => {
                let (class, next) = class::parse(&chars, at)?;
                tokens.push(Token::Class(class));
                at = next;
                grammar = true;
            }
            '\\' => {
                let (literal, next) = escape::parse(&chars, at)?;
                tokens.push(Token::Literal(literal));
                at = next;
                grammar = true;
            }
            ']' | '^' => return Err(Error::InvalidConfig),
            '*' if chars.get(at + 1) == Some(&'*') => {
                // Only component-wide ** forms are in this subset.
                let before = at == 0 || chars[at - 1] == '/';
                let after = at + 2 == chars.len() || chars[at + 2] == '/';
                if !before || !after {
                    return Err(Error::InvalidConfig);
                }
                if at + 2 == chars.len() {
                    if at == 0 {
                        return Ok(Matcher::Suffix(String::new()));
                    }
                    if !wildcard && !grammar {
                        return Ok(Matcher::Prefix(text[..text.len() - 2].to_owned()));
                    }
                    tokens.push(Token::AnyTail);
                    at += 2;
                } else {
                    tokens.push(Token::Directories);
                    at += 3;
                }
                wildcard = true;
            }
            '*' => {
                tokens.push(Token::Star);
                wildcard = true;
                at += 1;
            }
            '?' => {
                tokens.push(Token::One);
                wildcard = true;
                at += 1;
            }
            c => {
                tokens.push(Token::Literal(c));
                at += 1;
            }
        }
    }
    if !wildcard && !grammar {
        return Ok(Matcher::Exact(text.to_owned()));
    }
    // Python uses a byte suffix shortcut only while nothing after initial **
    // turns compilation into a regexp. '**/name' also matches root 'name'.
    if !grammar {
        if let Some(suffix) = text.strip_prefix("**").filter(|s| !s.contains(['*', '?'])) {
            return Ok(Matcher::Suffix(suffix.to_owned()));
        }
    }
    Ok(Matcher::Program(tokens))
}

impl Ignore {
    pub(super) fn parse(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_BYTES {
            return Err(Error::ResponseTooLarge);
        }
        let text = String::from_utf8_lossy(raw);
        let mut rules = Vec::new();
        let mut any_negation = false;
        for (index, line) in text.split('\n').enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let line = if index == 0 {
                line.strip_prefix('\u{feff}').unwrap_or(line)
            } else {
                line
            };
            if line.starts_with('#') {
                continue;
            }
            let mut value = line.trim_matches(go_space);
            if value.is_empty() {
                continue;
            }
            let invert = value.starts_with('!');
            if invert {
                value = value[1..].trim_matches(go_space);
            }
            let value = if value.is_empty() {
                String::new()
            } else {
                let c = clean(value);
                if c.len() > 1 && c.starts_with('/') {
                    c[1..].to_owned()
                } else {
                    c
                }
            };
            let retained = if invert { format!("!{value}") } else { value };
            if retained.len() > MAX_RULE_BYTES || rules.len() == MAX_RULES {
                return Err(Error::ResponseTooLarge);
            }
            // Matcher applies path cleaning once more before identifying '!'.
            let retained = clean(&retained);
            let exclusion = retained.starts_with('!');
            let body = if exclusion { &retained[1..] } else { &retained };
            if body.is_empty() {
                return Err(Error::InvalidConfig);
            }
            let matcher = compile(body)?;
            rules.push(Rule { exclusion, matcher });
            any_negation |= exclusion;
        }
        Ok(Self {
            rules,
            any_negation,
            work: 0,
        })
    }

    fn charge(work: &mut usize, n: usize) -> Result<(), Error> {
        *work = work
            .checked_add(n)
            .filter(|x| *x <= MAX_WORK)
            .ok_or(Error::ResponseTooLarge)?;
        Ok(())
    }

    fn matches(matcher: &Matcher, rel: &str, work: &mut usize) -> Result<bool, Error> {
        match matcher {
            Matcher::Exact(p) => {
                Self::charge(work, p.len().max(rel.len()).max(1))?;
                Ok(rel == p)
            }
            Matcher::Prefix(p) => {
                Self::charge(work, p.len().max(1))?;
                Ok(rel.starts_with(p))
            }
            Matcher::Suffix(p) => {
                Self::charge(work, p.len().saturating_mul(2).max(1))?;
                Ok(rel.ends_with(p) || p.strip_prefix('/').is_some_and(|s| rel == s))
            }
            Matcher::Program(tokens) => {
                let chars: Vec<char> = rel.chars().collect();
                let mut row = vec![false; chars.len() + 1];
                row[0] = true;
                for token in tokens {
                    let mut next = vec![false; row.len()];
                    match token {
                        Token::Literal(c) => {
                            for i in 0..row.len() {
                                Self::charge(work, 1)?;
                                if i < chars.len() && row[i] && chars[i] == *c {
                                    next[i + 1] = true;
                                }
                            }
                        }
                        Token::Class(class) => {
                            for i in 0..row.len() {
                                Self::charge(work, 1)?;
                                if i < chars.len() && row[i] {
                                    Self::charge(work, class.cost())?;
                                    if class.matches(chars[i]) {
                                        next[i + 1] = true;
                                    }
                                }
                            }
                        }
                        Token::One => {
                            for i in 0..row.len() {
                                Self::charge(work, 1)?;
                                if i < chars.len() && row[i] && chars[i] != '/' {
                                    next[i + 1] = true;
                                }
                            }
                        }
                        Token::Star | Token::AnyTail => {
                            Self::charge(work, 1)?;
                            next[0] = row[0];
                            for i in 1..row.len() {
                                Self::charge(work, 1)?;
                                next[i] = row[i]
                                    || (next[i - 1]
                                        && (matches!(token, Token::AnyTail)
                                            && chars[i - 1] != '\n'
                                            || chars[i - 1] != '/'
                                                && matches!(token, Token::Star)));
                            }
                        }
                        Token::Directories => {
                            Self::charge(work, 1)?;
                            next[0] = row[0];
                            let mut running = false;
                            for i in 1..row.len() {
                                Self::charge(work, 1)?;
                                running = (running || row[i - 1]) && chars[i - 1] != '\n';
                                next[i] = row[i] || (running && chars[i - 1] == '/');
                            }
                        }
                    }
                    row = next;
                }
                Ok(row[chars.len()])
            }
        }
    }

    pub(super) fn classify(
        &mut self,
        rel: &str,
        parent: &[bool],
    ) -> Result<(bool, Vec<bool>), Error> {
        let mut excluded = false;
        let known = !self.rules.is_empty() && parent.len() == self.rules.len();
        let mut state = vec![false; self.rules.len()];
        for (i, rule) in self.rules.iter().enumerate() {
            Self::charge(&mut self.work, 1)?;
            let mut matched = known && parent[i];
            if !matched {
                if rule.exclusion != excluded {
                    continue;
                }
                matched = Self::matches(&rule.matcher, rel, &mut self.work)?;
                if !matched && !known {
                    for (offset, _) in rel.match_indices('/') {
                        Self::charge(&mut self.work, 1)?;
                        if Self::matches(&rule.matcher, &rel[..offset], &mut self.work)? {
                            matched = true;
                            break;
                        }
                    }
                }
            }
            state[i] = matched;
            if matched {
                excluded = !rule.exclusion;
            }
        }
        Ok((excluded, state))
    }

    pub(super) fn may_reinclude(&self, _rel: &str) -> bool {
        self.any_negation
    }
}

#[cfg(test)]
#[path = "ignore_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "ignore_grammar_work_tests.rs"]
mod grammar_work_tests;
