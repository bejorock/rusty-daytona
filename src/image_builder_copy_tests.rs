use super::*;
use std::fs;
use std::path::Path;

fn base() -> ImageBuilder {
    ImageBuilder::from_registry("alpine").unwrap()
}

#[test]
fn copy_render_order_branch_and_unicode() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("café.txt");
    fs::write(&file, b"not read during rendering").unwrap();
    let dir = temp.path().join("empty");
    fs::create_dir(&dir).unwrap();
    let original = base();
    let result = original
        .clone()
        .run_commands(&["echo hi"])
        .unwrap()
        .add_local_file(&file, " /app/ ")
        .unwrap()
        .workdir("/work")
        .unwrap()
        .add_local_dir(&dir, "/dst")
        .unwrap()
        .add_local_file(&file, "$literal")
        .unwrap();
    assert_eq!(result.to_dockerfile(), "FROM alpine\nRUN echo hi\nCOPY [\".daytona-context/1/café.txt\", \"/app/café.txt\"]\nWORKDIR /work\nCOPY [\".daytona-context/2\", \"/dst\"]\nCOPY [\".daytona-context/3/café.txt\", \"$literal\"]\n");
    assert!(result.has_local_sources());
    assert_eq!(result.bare_registry_ref(), None);
    assert!(!original.has_local_sources());
    assert_eq!(original.to_dockerfile(), "FROM alpine\n");
    assert_eq!(original.bare_registry_ref(), Some("alpine"));
    assert_eq!(format!("{result:?}"), "ImageBuilder { [REDACTED] }");
}

#[test]
fn copy_render_fallback_and_lexer_escapes() {
    let temp = tempfile::tempdir().unwrap();
    for c in [
        '$', '\\', '*', '?', '[', ']', '\'', '"', '\u{1}', '\u{7f}', '\u{80}', '\u{9f}',
    ] {
        let name = format!("é{c}z");
        let path = temp.path().join(&name);
        fs::write(&path, b"").unwrap();
        let result = base().add_local_file(&path, "/out/").unwrap();
        let escaped: String = name
            .chars()
            .flat_map(|x| {
                if matches!(x, '\\' | '$' | '\'' | '"') {
                    vec!['\\', x]
                } else {
                    vec![x]
                }
            })
            .collect();
        let expected = format!(
            "FROM alpine\nCOPY [\".daytona-context/1/file\", {}]\n",
            serde_json::to_string(&format!("/out/{escaped}")).unwrap()
        );
        assert_eq!(result.to_dockerfile(), expected, "character {c:?}");
    }
}

#[test]
fn copy_render_validation_and_eligibility() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("secret-source");
    fs::write(&file, b"").unwrap();
    for remote in ["", "\u{1c}\u{2003}", "a\nb", "a\u{7f}b", "end\\", "end\\\\"] {
        let err = base().add_local_file(&file, remote).unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        assert!(!format!("{err:?} {err}").contains("secret-source"));
    }
    let error = base()
        .add_local_file(&file, "secret-destination\nx")
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains("secret-destination"));
    let b = base()
        .add_local_file(&file, "\u{2003}/é\u{80}x\u{2003}")
        .unwrap();
    assert!(b.to_dockerfile().contains("\"/é\u{80}x\""));
    for dockerfile in [
        "# escape=`\nFROM x",
        "# escape=invalid\nFROM x",
        "FROM x\nRUN echo \\",
    ] {
        let b = ImageBuilder::from_dockerfile(dockerfile).unwrap();
        assert!(matches!(
            b.add_local_file(Path::new("/does-not-exist"), "/x"),
            Err(Error::InvalidConfig)
        ));
    }
    assert!(ImageBuilder::from_dockerfile("# escape=\\\nFROM x")
        .unwrap()
        .add_local_file(&file, "/x")
        .is_ok());
}

#[test]
fn copy_render_source_count_and_limits() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("f");
    fs::write(&file, b"").unwrap();
    let mut b = base();
    for _ in 0..64 {
        b = b.add_local_file(&file, "/x").unwrap();
    }
    let branch = b.clone();
    assert!(matches!(
        b.add_local_file(Path::new("/nonexistent"), "/x"),
        Err(Error::ResponseTooLarge)
    ));
    assert_eq!(branch.local_sources.len(), 64);

    let prefix = "FROM alpine\nCOPY [\".daytona-context/1/f\", \"";
    let suffix = "\"]\n";
    let destination = format!(
        "é\\\"{}",
        "x".repeat(LIMIT - prefix.len() - suffix.len() - 6)
    );
    let fits = base().add_local_file(&file, &destination).unwrap();
    assert_eq!(fits.to_dockerfile().len(), LIMIT);
    assert!(matches!(
        base().add_local_file(&file, &(destination + "x")),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        base().add_local_file(&file, &"x".repeat(LIMIT * 4)),
        Err(Error::InvalidConfig)
    ));
    let mut writer = Writer::new();
    writer.push(&"x".repeat(LIMIT * 4));
    assert!(writer.overflow);
    assert_eq!(writer.text.capacity(), 0);
}
