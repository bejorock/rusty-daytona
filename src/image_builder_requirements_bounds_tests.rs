use super::*;
use std::fs;
use std::os::unix::fs::symlink;

#[test]
fn requirements_rejects_missing_wrong_kind_and_final_symlink_without_disclosing_paths() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("secret-requirements");
    let missing = temp.path().join("secret-missing");
    let directory = temp.path().join("secret-directory");
    let link = temp.path().join("secret-link");
    fs::write(&file, b"not requirements syntax").unwrap();
    fs::create_dir(&directory).unwrap();
    symlink(&file, &link).unwrap();

    let original = ImageBuilder::from_registry("secret-base").unwrap();
    for path in [&missing, &directory, &link] {
        let error = original
            .clone()
            .pip_install_from_requirements(path)
            .unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        for text in [format!("{error:?}"), format!("{error}")] {
            assert!(!text.contains("secret"));
        }
        assert_eq!(original.to_dockerfile(), "FROM secret-base\n");
        assert!(!original.has_local_sources());
    }
    let declared = original.pip_install_from_requirements(&file).unwrap();
    let debug = format!("{declared:?}");
    assert!(!debug.contains("secret-base"));
    assert!(!debug.contains("secret-requirements"));
    assert!(declared.to_dockerfile().contains("secret-requirements"));
}

#[test]
fn requirements_checks_escape_and_pending_at_declaration() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("req");
    fs::write(&file, b"").unwrap();
    let accepted = ImageBuilder::from_dockerfile("# escape=\\\nFROM x")
        .unwrap()
        .pip_install_from_requirements(&file)
        .unwrap();
    assert!(accepted
        .to_dockerfile()
        .contains("RUN python -m pip install -r /.requirements.txt\n"));

    for content in [
        "# escape=`\nFROM x",
        "# escape=invalid\nFROM x",
        "FROM x\nRUN echo \\",
    ] {
        let original = ImageBuilder::from_dockerfile(content).unwrap();
        let before = original.to_dockerfile();
        // Missing path makes eligibility precedence observable without reading a file.
        assert!(matches!(
            original
                .clone()
                .pip_install_from_requirements(&temp.path().join("missing")),
            Err(Error::InvalidConfig)
        ));
        assert!(matches!(
            original.clone().pip_install_from_requirements(&file),
            Err(Error::InvalidConfig)
        ));
        assert_eq!(original.to_dockerfile(), before);
        assert!(!original.has_local_sources());
    }
}

#[test]
fn requirements_source_limit_includes_existing_declarations_and_precedes_filesystem() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("req");
    fs::write(&file, b"").unwrap();
    let mut builder = ImageBuilder::from_registry("x").unwrap();
    for _ in 0..63 {
        builder = builder.add_local_file(&file, "/existing").unwrap();
    }
    let original = builder.clone();
    let full = builder.pip_install_from_requirements(&file).unwrap();
    assert_eq!(full.local_sources.len(), 64);
    assert!(full.to_dockerfile().contains(".daytona-context/64/req"));
    assert_eq!(original.local_sources.len(), 63);
    let before = full.to_dockerfile();
    assert!(matches!(
        full.clone()
            .pip_install_from_requirements(&temp.path().join("missing")),
        Err(Error::ResponseTooLarge)
    ));
    assert_eq!(full.to_dockerfile(), before);
    assert_eq!(full.local_sources.len(), 64);
}

#[test]
fn requirements_rendered_limit_counts_utf8_and_final_lf_for_both_steps() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("req");
    fs::write(&file, b"").unwrap();
    let short = ImageBuilder::from_dockerfile("FROM x\n# é").unwrap();
    let short_len = short.to_dockerfile().len();
    let copy_delta = short
        .clone()
        .add_local_file(&file, "/.requirements.txt")
        .unwrap()
        .to_dockerfile()
        .len()
        - short_len;
    let both_delta = short
        .pip_install_from_requirements(&file)
        .unwrap()
        .to_dockerfile()
        .len()
        - short_len;
    assert!(both_delta > copy_delta);

    // The comment contributes UTF-8 bytes, not character count, to the cap.
    let sized = |rendered_base_len: usize| {
        let prefix = "FROM x\n# é";
        let content = format!(
            "{prefix}{}",
            "x".repeat(rendered_base_len - prefix.len() - 1)
        );
        let builder = ImageBuilder::from_dockerfile(&content).unwrap();
        assert_eq!(builder.to_dockerfile().len(), rendered_base_len);
        builder
    };
    let original = sized(65_536 - both_delta);
    let exact = original
        .clone()
        .pip_install_from_requirements(&file)
        .unwrap()
        .to_dockerfile();
    assert_eq!(exact.len(), 65_536);
    assert!(exact.ends_with('\n'));
    assert_eq!(exact.chars().count() + 1, exact.len());

    let run_failure = sized(65_537 - both_delta);
    let before_run = run_failure.to_dockerfile();
    let copy = run_failure
        .clone()
        .add_local_file(&file, "/.requirements.txt")
        .unwrap();
    assert!(copy.to_dockerfile().len() <= 65_536);
    assert_eq!(copy.to_dockerfile().len() + both_delta - copy_delta, 65_537);
    assert!(matches!(
        run_failure.clone().pip_install_from_requirements(&file),
        Err(Error::InvalidConfig)
    ));
    assert_eq!(run_failure.to_dockerfile(), before_run);
    assert!(!run_failure.has_local_sources());
    assert!(run_failure
        .clone()
        .add_local_file(&file, "/.requirements.txt")
        .is_ok());

    let copy_failure = sized(65_537 - copy_delta);
    let before_copy = copy_failure.to_dockerfile();
    assert!(matches!(
        copy_failure
            .clone()
            .add_local_file(&file, "/.requirements.txt"),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        copy_failure.clone().pip_install_from_requirements(&file),
        Err(Error::InvalidConfig)
    ));
    assert_eq!(copy_failure.to_dockerfile(), before_copy);
    assert!(!copy_failure.has_local_sources());
    assert!(copy_failure.clone().run_commands(&["x"]).is_ok());
}
