use super::*;

fn base() -> ImageBuilder {
    ImageBuilder::from_registry("x").unwrap()
}
fn bad<T>(r: Result<T, Error>) {
    assert!(matches!(r, Err(Error::InvalidConfig)));
}

#[test]
fn golden_and_branch() {
    let b = ImageBuilder::from_registry(" alpine ").unwrap();
    assert_eq!(b.to_dockerfile(), "FROM alpine\n");
    assert_eq!(b.bare_registry_ref(), Some("alpine"));
    let chain = b
        .clone()
        .run_commands(&[" echo hi ", "echo bye"])
        .unwrap()
        .workdir(" /app ")
        .unwrap()
        .user(" root ")
        .unwrap()
        .cmd(&["echo", " hi "])
        .unwrap()
        .entrypoint(&["/bin/sh", "-c"])
        .unwrap();
    assert_eq!(chain.to_dockerfile(), "FROM alpine\nRUN echo hi\nRUN echo bye\nWORKDIR /app\nUSER root\nCMD [\"echo\", \" hi \"]\nENTRYPOINT [\"/bin/sh\", \"-c\"]\n");
    assert_eq!(chain.bare_registry_ref(), None);
    assert_eq!(
        b.clone().env_many(&[]).unwrap().bare_registry_ref(),
        Some("alpine")
    );
    assert_eq!(b.to_dockerfile(), "FROM alpine\n");
    let b = ImageBuilder::from_dockerfile("  FROM x\n  ").unwrap();
    assert_eq!(b.to_dockerfile(), "FROM x\n");
    assert_eq!(b.bare_registry_ref(), None);
}
#[test]
fn pip_env_json_golden() {
    assert_eq!(
        base()
            .pip_install(&["plain", "a b", "x'y", "é", "a+b", "a$b"])
            .unwrap()
            .to_dockerfile(),
        "FROM x\nRUN python -m pip install plain 'a b' 'x'\"'\"'y' 'é' a+b 'a$b'\n"
    );
    assert_eq!(
        base()
            .env_many(&[(" A ", " a$\"\\'é "), ("B", "x")])
            .unwrap()
            .to_dockerfile(),
        "FROM x\nENV A=\" a\\$\\\"\\\\'é \"\nENV B=\"x\"\n"
    );
    assert_eq!(
        base().env("a\\", "é").unwrap().to_dockerfile(),
        "FROM x\nENV a\\=\"é\"\n"
    );
    assert_eq!(
        base()
            .cmd(&[" é ", "a\nb", "\u{1}", "x\"\\"])
            .unwrap()
            .to_dockerfile(),
        "FROM x\nCMD [\" é \", \"a\\nb\", \"\\u0001\", \"x\\\"\\\\\"]\n"
    );
    assert_eq!(
        base()
            .entrypoint(&["\x08\t\n\x0c\r", "x"])
            .unwrap()
            .to_dockerfile(),
        "FROM x\nENTRYPOINT [\"\\b\\t\\n\\f\\r\", \"x\"]\n"
    );
}
#[test]
fn validation_and_redaction() {
    for s in ["", "  ", "a\nb", "a\x7fb", "end\\", "end\\\\"] {
        bad(ImageBuilder::from_registry(s));
        bad(base().run_commands(&["ok", s]));
        bad(base().pip_install(&[s]));
        bad(base().user(s));
        bad(base().workdir(s));
    }
    for s in ["", "a=b", "a b", "a\u{1c}b", "a\u{a0}b", "a\x01b", "a\x7fb"] {
        bad(base().env(s, "v"));
    }
    for s in ["", "   ", "\tx", "x\x7f"] {
        bad(base().env("x", s));
    }
    bad(base().env_many(&[("A", "x"), (" A ", "y")]));
    bad(base().cmd(&[]));
    bad(base().cmd(&["  "]));
    bad(base().entrypoint(&[]));
    bad(base().run_commands(&[]));
    bad(base().pip_install(&[]));
    let b = ImageBuilder::from_registry("secret-base").unwrap();
    assert!(!format!("{b:?}").contains("secret-base"));
    let e = b.env("secret-name", "secret-value\n").unwrap_err();
    assert_eq!(e, Error::InvalidConfig);
    for s in [format!("{e:?}"), format!("{e}")] {
        assert!(!s.contains("secret"));
    }
}
#[test]
fn whitespace_and_controls() {
    for c in [
        '\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}', '\u{85}', '\u{a0}', '\u{2003}', '\u{2028}',
        '\u{3000}',
    ] {
        let value = format!("{c}name{c}");
        assert_eq!(
            ImageBuilder::from_registry(&value).unwrap().to_dockerfile(),
            "FROM name\n"
        );
    }
    for c in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}'] {
        bad(base().run_commands(&[&format!("a{c}b")]));
    }
    assert_eq!(
        ImageBuilder::from_dockerfile("FROM x\n\x01")
            .unwrap()
            .to_dockerfile(),
        "FROM x\n\x01\n"
    );
    assert_eq!(
        base()
            .pip_install(&["\u{2003}abc\u{2003}"])
            .unwrap()
            .to_dockerfile(),
        "FROM x\nRUN python -m pip install abc\n"
    );
}
#[test]
fn parser_and_continuation() {
    for (s, blocked) in [
        ("FROM x\nRUN echo x \\", true),
        ("FROM x\nRUN echo x \\\\", false),
        ("FROM x\n\\", false),
        ("FROM x\nRUN x \\\n# comment\n  ", true),
        ("FROM x\nRUN x \\\n next", false),
        ("FROM x\nRUN <<EOF \\", true),
    ] {
        assert_eq!(
            ImageBuilder::from_dockerfile(s)
                .unwrap()
                .run_commands(&["true"])
                .is_err(),
            blocked,
            "{s:?}"
        );
    }
    for (s, is_backslash) in [
        ("# escape=`\nFROM x", false),
        ("\u{feff}# EsCaPe = \\\nFROM x", true),
        ("\u{a0}#\u{b}escape = `\nFROM x", false),
        ("# escape=xx\nFROM x", false),
        ("# escape= \nFROM x", false),
        ("# escape=\n# escape=`\nFROM x", true),
        ("# unknown=x\n# escape=`\nFROM x", true),
        ("# syntax=x\n\n# escape=`\nFROM x", true),
        ("# comment\n# escape=`\nFROM x", true),
        ("FROM x\n# escape=`", true),
        ("# escape=`\n# escape=\\\nFROM x", false),
        ("#\u{feff}escape=`\nFROM x", true),
        ("# escape\u{b}= `\nFROM x", true),
        ("# escape\u{a0}= `\nFROM x", true),
    ] {
        assert_eq!(
            ImageBuilder::from_dockerfile(s)
                .unwrap()
                .env_many(&[])
                .is_ok(),
            is_backslash,
            "{s:?}"
        );
    }
    let b = ImageBuilder::from_dockerfile("# escape=`\nFROM x").unwrap();
    bad(b.clone().run_commands(&["echo `"]));
    assert!(b.run_commands(&["echo ``"]).is_ok());
    assert!(
        ImageBuilder::from_dockerfile("# escape=xx\nFROM x\nRUN x \\")
            .unwrap()
            .run_commands(&["ok"])
            .is_ok()
    );
}
#[test]
fn debian_versions() {
    for v in ["3.10", "3.11", "3.12", "3.13", "3.14"] {
        let b = ImageBuilder::debian_slim(Some(v)).unwrap();
        assert_eq!(b.to_dockerfile(), format!("FROM python:{v}-slim-bookworm\nRUN apt-get update\nRUN apt-get install -y gcc gfortran build-essential\nRUN pip install --upgrade pip\nRUN echo 'debconf debconf/frontend select Noninteractive' | debconf-set-selections\n"));
        assert_eq!(b.bare_registry_ref(), None);
    }
    assert_eq!(
        ImageBuilder::debian_slim(None).unwrap().to_dockerfile(),
        ImageBuilder::debian_slim(Some(" 3.13 "))
            .unwrap()
            .to_dockerfile()
    );
    for v in ["", "3.9", "3.15", "3. 13"] {
        bad(ImageBuilder::debian_slim(Some(v)));
    }
}
#[test]
fn byte_limits() {
    let s = "a".repeat(65530);
    let b = ImageBuilder::from_registry(&s).unwrap();
    let out = b.to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert_eq!(&out[..5], "FROM ");
    assert_eq!(&out[5..65535], s);
    assert_eq!(&out[65535..], "\n");
    bad(ImageBuilder::from_registry(&(s + "a")));
    let s = "a".repeat(65535);
    let out = ImageBuilder::from_dockerfile(&s).unwrap().to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert_eq!(&out[..65535], s);
    assert_eq!(&out[65535..], "\n");
    bad(ImageBuilder::from_dockerfile(&(s + "a")));
    let s = "a".repeat(65524);
    let b = base().run_commands(&[&s]).unwrap();
    let out = b.to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert_eq!(&out[..11], "FROM x\nRUN ");
    assert_eq!(&out[11..65535], s);
    assert_eq!(&out[65535..], "\n");
    bad(base().run_commands(&[&(s + "a")]));
    let s = "é".repeat(32762);
    let out = base().run_commands(&[&s]).unwrap().to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert_eq!(&out[..11], "FROM x\nRUN ");
    assert_eq!(&out[11..65535], s);
    assert_eq!(&out[65535..], "\n");
    bad(base().run_commands(&[&(s + "a")]));
    let s = "a".repeat(65520);
    let b = base().env("A", &s).unwrap();
    assert_eq!(b.to_dockerfile().len(), 65536);
    bad(base().env("A", &(s + "a")));
    let s = "a".repeat(65520);
    assert_eq!(base().cmd(&[&s]).unwrap().to_dockerfile().len(), 65536);
    bad(base().cmd(&[&(s + "a")]));
}

#[test]
fn expanded_limits_and_wire_framing() {
    let json = format!("{}\"", "a".repeat(65518));
    let b = base().cmd(&[&json]).unwrap();
    let out = b.to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert!(out.starts_with("FROM x\nCMD [\"aaa"));
    assert!(out.ends_with("aaa\\\"\"]\n"));
    bad(base().cmd(&[&format!("{json}a")]));
    let shell = format!("{}'", "a".repeat(65495));
    let out = base().pip_install(&[&shell]).unwrap().to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert!(out.starts_with("FROM x\nRUN python -m pip install 'aaa"));
    assert!(out.ends_with("aaa'\"'\"''\n"));
    bad(base().pip_install(&[&format!("{shell}a")]));
    let value = format!("{}$\\\"", "a".repeat(65514));
    let out = base().env("A", &value).unwrap().to_dockerfile();
    assert_eq!(out.len(), 65536);
    assert!(out.starts_with("FROM x\nENV A=\"aaa"));
    assert!(out.ends_with("aaa\\$\\\\\\\"\"\n"));
    bad(base().env("A", &format!("{value}a")));
    // An escaped declaration requires extra bytes in compact JSON framing.
    let mut compact = Writer::new();
    compact.push("{\"dockerfile\":");
    compact.json(&out, false);
    compact.push("}");
    assert!(compact.overflow);
}

#[test]
fn bounded_writer_and_cached_scanner() {
    // Structural proof: regardless of writes, Writer never retains more than
    // LIMIT bytes and remains overflowed; validation still inspects late items.
    let huge = "x".repeat(1_000_000);
    let mut w = Writer::new();
    w.push(&huge);
    assert!(w.overflow);
    assert_eq!(w.text.len(), 0);
    w.json(&huge, false);
    assert_eq!(w.text.len(), 0);
    bad(base().run_commands(&[&huge, "bad\nvalue"]));
    SCANS.with(|c| c.set(0));
    let docker = format!("FROM x\n# {}", "x".repeat(60000));
    let b = ImageBuilder::from_dockerfile(&docker).unwrap();
    assert_eq!(SCANS.with(|c| c.get()), 2);
    let commands = vec!["ok"; 500];
    let b = b.run_commands(&commands).unwrap();
    let entries = (0..100).map(|i| format!("N{i}")).collect::<Vec<_>>();
    let pairs = entries
        .iter()
        .map(|s| (s.as_str(), "x"))
        .collect::<Vec<_>>();
    let _ = b.env_many(&pairs).unwrap();
    assert_eq!(SCANS.with(|c| c.get()), 2);
}

#[test]
fn pending_base_empty_and_competing_validation_order() {
    let b = ImageBuilder::from_dockerfile("FROM x\nRUN echo x \\").unwrap();
    let unchanged = b.clone().env_many(&[]).unwrap();
    assert_eq!(unchanged.to_dockerfile(), "FROM x\nRUN echo x \\\n");
    assert_eq!(unchanged.bare_registry_ref(), None);
    bad(b.clone().run_commands(&["ok"]));
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(b.clone().run_commands(&[]));
    assert_eq!(ENV_STATS.with(|s| s.get().run_validated), 0);
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(b.clone().run_commands(&["ok", "bad\nline", "later"]));
    let stats = ENV_STATS.with(|s| s.get());
    assert_eq!(stats.run_validated, 2);
    assert!(stats.run_failed);

    let non_backslash = ImageBuilder::from_dockerfile("# escape=`\nFROM x\nRUN x `").unwrap();
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(non_backslash
        .clone()
        .env_many(&[("A", "x"), (" A ", "bad\nvalue")]));
    let stats = ENV_STATS.with(|s| s.get());
    assert_eq!(stats.entries, 2);
    assert!(stats.value_failed);
    assert!(!stats.duplicate_checked && !stats.escape_checked && !stats.append_reached);
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(non_backslash.clone().env_many(&[("A", "x"), (" A ", "y")]));
    let stats = ENV_STATS.with(|s| s.get());
    assert!(stats.duplicate_checked && !stats.escape_checked && !stats.append_reached);
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(non_backslash.clone().env("bad=name", "bad\nvalue"));
    let stats = ENV_STATS.with(|s| s.get());
    assert!(stats.name_failed && !stats.value_failed && !stats.duplicate_checked);
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(non_backslash.env_many(&[]));
    let stats = ENV_STATS.with(|s| s.get());
    assert!(stats.duplicate_checked && stats.escape_checked && !stats.append_reached);
}

#[test]
fn env_many_public_allocation_and_late_validation_observation() {
    // The caller owns these inputs; the operation may only retain borrowed
    // names in the bounded set and a bounded expansion in the Writer.
    let names: Vec<String> = (0..100_000).map(|i| format!("N{i:06}")).collect();
    let mut pairs: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(base().env_many(&pairs));
    let stats = ENV_STATS.with(|s| s.get());
    assert_eq!(stats.entries, 100_000);
    assert!(stats.overflow_at_entry && stats.append_reached);
    // Every admitted name contributes at least eight rendered bytes; only
    // the first overflowing entry can be inserted beyond that bound.
    assert!(stats.set_capacity <= 2 * (LIMIT / 8 + 1));
    assert!(stats.writer_capacity <= 2 * LIMIT);

    pairs[99_999].1 = "invalid\nvalue";
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(base().env_many(&pairs));
    let stats = ENV_STATS.with(|s| s.get());
    assert_eq!(stats.entries, 100_000);
    assert!(stats.overflow_at_entry && stats.value_failed && !stats.duplicate_checked);
    assert!(stats.set_capacity <= 2 * (LIMIT / 8 + 1));
    assert!(stats.writer_capacity <= 2 * LIMIT);

    let huge = "x".repeat(1_000_000);
    ENV_STATS.with(|s| s.set(EnvStats::new()));
    bad(base().env_many(&[("HUGE", &huge), ("LAST", "bad\nvalue")]));
    let stats = ENV_STATS.with(|s| s.get());
    assert_eq!(stats.entries, 2);
    assert!(stats.overflow_at_entry && stats.value_failed && !stats.duplicate_checked);
    assert!(stats.writer_capacity <= 2 * LIMIT);
    assert!(stats.set_capacity <= 4);
}
