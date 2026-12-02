use super::*;
use std::collections::{BTreeMap, BTreeSet};

// Synthetic cases transcribed from the pinned shared BuildKit corpus.
#[test]
fn ignore_pinned_oracle_accepted_cases() {
    let cases: &[(usize, &str, &[&str], &[&str])] = &[
        (
            0,
            "**/*.pem\n**/.env\n!config\n",
            &[
                "config/server.pem",
                "config/.env",
                "config/app.yaml",
                "app.pem",
            ],
            &["config/", "config/app.yaml"],
        ),
        (
            1,
            "docs\n!docs/README.md\ndocs\n",
            &["docs/README.md", "docs/a.md"],
            &["docs/", "docs/README.md"],
        ),
        (
            2,
            "**/*.key\n!certs\n",
            &["certs/server.key", "certs/a"],
            &["certs/", "certs/a"],
        ),
        (
            3,
            "*/*.log\n!build\n",
            &["build/x.log", "build/y"],
            &["build/", "build/y"],
        ),
        (4, "*\n!a/b\na\n", &["a/b", "a/c"], &["a/", "a/b"]),
        (
            5,
            "a/**\n*/a/*.txt\n!a\n",
            &["a/a/x.txt", "a/b.txt", "a/a/y"],
            &["a/"],
        ),
        (6, "a/b\n!a\n", &["a/b/c", "a/d"], &["a/", "a/d"]),
        (
            7,
            "build\n!build/keep\nbuild\n",
            &["build/keep", "build/x"],
            &["build/", "build/keep"],
        ),
        (
            8,
            "node_modules\n!node_modules/foo\n**/node_modules\n",
            &["node_modules/foo/i.js", "node_modules/bar/i.js"],
            &[
                "node_modules/",
                "node_modules/foo/",
                "node_modules/foo/i.js",
            ],
        ),
        (
            9,
            "*.md\n!docs\n",
            &["docs/a.md", "a.md"],
            &["docs/", "docs/a.md"],
        ),
        (
            10,
            "docs\n!docs/**\n",
            &["docs/a/b.md"],
            &["docs/", "docs/a/", "docs/a/b.md"],
        ),
        (
            11,
            "secrets\n!secrets/public\n",
            &["secrets/private.key", "secrets/public/cert.pem"],
            &["secrets/", "secrets/public/", "secrets/public/cert.pem"],
        ),
        (
            12,
            "vendor\n!**/LICENSE\n",
            &["vendor/lib/code.go", "vendor/lib/LICENSE"],
            &["vendor/", "vendor/lib/", "vendor/lib/LICENSE"],
        ),
        (
            13,
            "a/**/c\n",
            &["a/c", "a/b/c", "a/b/d/c", "a/b/x"],
            &["a/", "a/b/", "a/b/d/", "a/b/x"],
        ),
        (14, "a?c\n", &["abc", "a/c/x"], &["a/", "a/c/", "a/c/x"]),
        (15, " #x\n#y\n", &["#x", "#y", "x"], &["#y", "x"]),
        (18, "﻿*.log\n", &["a.log", "b"], &["b"]),
        (22, "x y\n", &["x y", "x"], &["x"]),
        (
            23,
            "**\n!a/b/c\n",
            &["a/b/c", "a/b/d", "e"],
            &["a/", "a/b/", "a/b/c"],
        ),
        (24, "/a\n", &["a/x", "b/a"], &["b/", "b/a"]),
        (28, "a/\n", &["a/x", "ab"], &["ab"]),
    ];
    for &(id, rules, files, expected) in cases {
        let mut matcher = Ignore::parse(rules.as_bytes()).unwrap();
        let mut all = BTreeSet::new();
        for &file in files {
            for (i, _) in file.match_indices('/') {
                all.insert(file[..i].to_owned());
            }
            all.insert(file.to_owned());
        }
        let mut states = BTreeMap::<String, Vec<bool>>::new();
        let mut included = BTreeSet::new();
        for path in &all {
            let parent = path
                .rsplit_once('/')
                .and_then(|(p, _)| states.get(p))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let (excluded, state) = matcher.classify(path, parent).unwrap();
            states.insert(path.clone(), state);
            if !excluded {
                let dir = !files.contains(&path.as_str());
                included.insert(format!("{path}{}", if dir { "/" } else { "" }));
                for (i, _) in path.match_indices('/') {
                    included.insert(format!("{}/", &path[..i]));
                }
            }
        }
        let expected: BTreeSet<String> = expected.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(included, expected, "oracle case {id}");
    }
}

#[test]
fn ignore_refuses_unsupported_oracle_cases() {
    for raw in [
        "[a-]",
        "[]",
        "[z-a]",
        "a\n!foo\\q",
        "foo\\q",
        "x*/[",
        "\n\u{feff}*.log",
        "a**b",
        "***",
        "a^b",
    ] {
        assert!(
            matches!(Ignore::parse(raw.as_bytes()), Err(Error::InvalidConfig)),
            "{raw:?}"
        );
    }
}

#[test]
fn ignore_parser_whitespace_comments_and_lossy() {
    let spaces = "\t\u{b}\u{c}\r \u{85}\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";
    let rules = format!("\u{feff}#comment\r\n{spaces}file{spaces}\r\n #indented\n");
    let mut matcher = Ignore::parse(rules.as_bytes()).unwrap();
    assert!(matcher.classify("file", &[]).unwrap().0);
    assert!(matcher.classify("#indented", &[]).unwrap().0);
    assert!(!matcher.classify("comment", &[]).unwrap().0);
    let mut m = Ignore::parse(b"\xff\n").unwrap();
    assert!(m.classify("\u{fffd}", &[]).unwrap().0);
    assert!(matches!(Ignore::parse(b" !  "), Err(Error::InvalidConfig)));
    assert!(!Ignore::parse(b"").unwrap().classify("x", &[]).unwrap().0);
}

#[test]
fn ignore_rule_and_byte_limits() {
    assert!(Ignore::parse(&vec![b'#'; 65_536]).is_ok());
    assert!(matches!(
        Ignore::parse(&vec![b'#'; 65_537]),
        Err(Error::ResponseTooLarge)
    ));
    assert!(Ignore::parse("x\n".repeat(256).as_bytes()).is_ok());
    assert!(matches!(
        Ignore::parse("x\n".repeat(257).as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
    assert!(Ignore::parse("x".repeat(512).as_bytes()).is_ok());
    assert!(matches!(
        Ignore::parse("x".repeat(513).as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
    assert!(Ignore::parse(format!("!{}", "x".repeat(511)).as_bytes()).is_ok());
    assert!(matches!(
        Ignore::parse(format!("!{}", "x".repeat(512)).as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn ignore_globs_cleaning_and_unicode() {
    let mut m = Ignore::parse(b"**/name\na/**/c\nfoo/**\n?\n.\na/../z\n").unwrap();
    for p in ["name", "x/name", "a/c", "a/b/c", "foo/bar", "é", "z"] {
        assert!(m.classify(p, &[]).unwrap().0, "{p}");
    }
    assert!(!m.classify("zz", &[]).unwrap().0);
    assert!(
        Ignore::parse(b"*\n")
            .unwrap()
            .classify(".hidden", &[])
            .unwrap()
            .0
    );
    assert!(
        !Ignore::parse(b".\n")
            .unwrap()
            .classify("other", &[])
            .unwrap()
            .0
    );
}

#[test]
fn ignore_inherited_rule_order_and_reinclude() {
    let mut m = Ignore::parse(b"docs\n!docs/README.md\ndocs\n").unwrap();
    assert!(m.may_reinclude("anything"));
    let (excluded, parent) = m.classify("docs", &[]).unwrap();
    assert!(excluded);
    let (excluded, _) = m.classify("docs/README.md", &parent).unwrap();
    assert!(!excluded);
    assert!(m.classify("docs/other", &parent).unwrap().0);
    assert!(!Ignore::parse(b"docs").unwrap().may_reinclude("docs"));
}

#[test]
fn ignore_shared_work_boundary_and_fallback() {
    let mut m = Ignore::parse(b"a").unwrap();
    m.work = MAX_WORK - 2;
    assert!(m.classify("a", &[]).unwrap().0);
    assert_eq!(m.work, MAX_WORK);
    assert!(matches!(m.classify("a", &[]), Err(Error::ResponseTooLarge)));
    let mut m = Ignore::parse(b"a").unwrap();
    assert!(m.classify("a/b", &[]).unwrap().0);
    let used = m.work;
    m.work = MAX_WORK - used;
    assert!(m.classify("a/b", &[]).unwrap().0);
    assert!(matches!(
        m.classify("a/b", &[]),
        Err(Error::ResponseTooLarge)
    ));
    let mut m = Ignore::parse(format!("{}z", "*a".repeat(200)).as_bytes()).unwrap();
    let path = "a".repeat(4096);
    while m.classify(&path, &[]).is_ok() {}
    assert!(m.work <= MAX_WORK);
}

#[test]
fn ignore_oracle_exclusion_and_parent_states() {
    let mut m = Ignore::parse(b"a\n!a/b\na/b/c\n").unwrap();
    let (excluded, a) = m.classify("a", &[]).unwrap();
    assert!(excluded);
    assert_eq!(a, [true, false, false]);
    let (excluded, other) = m.classify("a/other", &a).unwrap();
    assert!(excluded);
    assert_eq!(other, [true, false, false]);
    let (excluded, b) = m.classify("a/b", &a).unwrap();
    assert!(!excluded);
    assert_eq!(b, [true, true, false]);
    let (excluded, c) = m.classify("a/b/c", &b).unwrap();
    assert!(excluded);
    assert_eq!(c, [true, true, true]);
    let (excluded, descendant) = m.classify("a/b/c/d", &c).unwrap();
    assert!(excluded);
    assert_eq!(descendant, [true, true, true]);
    let mut skipped = Ignore::parse(b"!x\nx\n").unwrap();
    let (excluded, state) = skipped.classify("x", &[]).unwrap();
    assert!(excluded);
    assert_eq!(state, [false, true]);
}

// Expected direct results checked with both validate_pattern and compile_pattern
// in the frozen Python 2.0.0a1 source; these are synthetic subset examples.
#[test]
fn ignore_grammar_pinned_direct_match_examples() {
    let cases: &[(&str, &[(&str, bool)])] = &[
        ("[a]", &[("a", true), ("b", false)]),
        (r"\#x", &[("#x", true), ("x", false)]),
        (r"\[a\]", &[("[a]", true), ("a", false)]),
        ("**/[ab]", &[("a", true), ("x/b", true), ("x/c", false)]),
        (
            r"**/\#x",
            &[
                ("#x", true),
                ("x/#x", true),
                ("a/b/#x", true),
                ("a\nb/#x", false),
                ("x/x", false),
            ],
        ),
        (r"\*", &[("*", true), ("x", false), ("**", false)]),
        (
            r"pre[ab]\?*",
            &[("prea?x", true), ("preb?", true), ("prec?x", false)],
        ),
        (
            "x[.-0]y",
            &[("x/y", true), ("x.y", true), ("x0y", true), ("x1y", false)],
        ),
        ("x[^a]y", &[("x/y", true), ("xay", false), ("xby", true)]),
        (r"\!x", &[("!x", true), ("x", false)]),
        (r"a\ b", &[("a b", true), ("ab", false)]),
    ];
    for (pattern, examples) in cases {
        let ignore = Ignore::parse(pattern.as_bytes()).unwrap();
        assert!(matches!(ignore.rules[0].matcher, Matcher::Program(_)));
        for (path, expected) in *examples {
            assert_eq!(
                Ignore::matches(&ignore.rules[0].matcher, path, &mut 0).unwrap(),
                *expected,
                "{pattern:?} {path:?}"
            );
        }
    }
    let mut backslash = Ignore::parse(br"a\\b").unwrap();
    assert!(backslash.classify(r"a\b", &[]).unwrap().0);
    let mut single = Ignore::parse(b"x?y").unwrap();
    assert!(!single.classify("x/y", &[]).unwrap().0);
}

#[test]
fn ignore_grammar_order_and_parent_fallback() {
    let mut m = Ignore::parse(b"[ab]ox\n![ab]ox/keep\\?\n[ab]ox/keep\\?/secret*\n").unwrap();
    let (excluded, parent) = m.classify("box", &[]).unwrap();
    assert!(excluded);
    let (excluded, child) = m.classify("box/keep?", &parent).unwrap();
    assert!(!excluded);
    assert!(m.classify("box/keep?/secret1", &child).unwrap().0);
    assert!(m.classify("box/other", &parent).unwrap().0);
    let mut fallback = Ignore::parse(b"[ab]ox\n![ab]ox/keep\\?\n[ab]ox/keep\\?/secret*\n").unwrap();
    assert!(!fallback.classify("box/keep?", &[]).unwrap().0);
    assert!(fallback.classify("box/keep?/secret1", &[]).unwrap().0);
    assert!(fallback.may_reinclude("box"));
}

#[test]
fn ignore_grammar_rejects_cleaned_and_unreachable_invalid_syntax() {
    // Python may validate before storing a regexp error or skip later rules;
    // this implementation deliberately rejects every retained invalid rule.
    for pattern in [
        "*\n[a-]",
        "*\n[z-a]",
        "[[:digit:]]",
        "[[:^digit:]]",
        r"\d",
        r"\pL",
        r"\x41",
        "a^b",
        "]",
        "[[]",
        "[a*]",
        "[a?]",
        "[a/b]",
        r"[a\/b]",
        r"a\/b",
        "a\\ ",
        "x\u{feff}y",
        "[a\u{feff}]",
        "x\n\u{feff}y",
        "a\\\t",
    ] {
        let result = Ignore::parse(pattern.as_bytes());
        assert!(matches!(result, Err(Error::InvalidConfig)), "{pattern:?}");
        let err = match result {
            Err(err) => err,
            Ok(_) => unreachable!(),
        };
        assert!(!format!("{err} {err:?}").contains(pattern));
    }
}
