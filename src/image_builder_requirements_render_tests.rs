use super::ImageBuilder;
use std::fs;

#[test]
fn requirements_render_in_order_with_fresh_positions_and_independent_branches() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("café.data");
    // These directives and deliberately invalid syntax are not interpreted here.
    fs::write(&path, b"-r missing-requirements\n--index-url https://example.invalid\nnot a valid requirement !!!\n").unwrap();

    let original = ImageBuilder::from_registry("alpine").unwrap();
    let before = original.clone().run_commands(&["echo before"]).unwrap();
    let first = before.clone().pip_install_from_requirements(&path).unwrap();
    let branch = first.clone().workdir("/branch").unwrap();
    let result = first
        .clone()
        .workdir("/between")
        .unwrap()
        .pip_install_from_requirements(&path)
        .unwrap()
        .run_commands(&["echo after"])
        .unwrap();

    let first_golden = concat!(
        "FROM alpine\n",
        "RUN echo before\n",
        "COPY [\".daytona-context/1/café.data\", \"/.requirements.txt\"]\n",
        "RUN python -m pip install -r /.requirements.txt\n",
    );
    assert_eq!(original.to_dockerfile(), "FROM alpine\n");
    assert_eq!(before.to_dockerfile(), "FROM alpine\nRUN echo before\n");
    assert_eq!(first.to_dockerfile(), first_golden);
    assert_eq!(
        branch.to_dockerfile(),
        concat!(
            "FROM alpine\n",
            "RUN echo before\n",
            "COPY [\".daytona-context/1/café.data\", \"/.requirements.txt\"]\n",
            "RUN python -m pip install -r /.requirements.txt\n",
            "WORKDIR /branch\n",
        )
    );
    assert_eq!(
        result.to_dockerfile(),
        concat!(
            "FROM alpine\n",
            "RUN echo before\n",
            "COPY [\".daytona-context/1/café.data\", \"/.requirements.txt\"]\n",
            "RUN python -m pip install -r /.requirements.txt\n",
            "WORKDIR /between\n",
            "COPY [\".daytona-context/2/café.data\", \"/.requirements.txt\"]\n",
            "RUN python -m pip install -r /.requirements.txt\n",
            "RUN echo after\n",
        )
    );

    let explicit = before
        .add_local_file(&path, "/.requirements.txt")
        .unwrap()
        .run_commands(&["python -m pip install -r /.requirements.txt"])
        .unwrap()
        .workdir("/between")
        .unwrap()
        .add_local_file(&path, "/.requirements.txt")
        .unwrap()
        .run_commands(&["python -m pip install -r /.requirements.txt"])
        .unwrap()
        .run_commands(&["echo after"])
        .unwrap();
    assert_eq!(result.to_dockerfile(), explicit.to_dockerfile());
}

#[test]
fn requirements_unsafe_basename_falls_back_without_appending_to_destination() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("é$unsafe.data");
    fs::write(&path, b"arbitrary input").unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .pip_install_from_requirements(&path)
        .unwrap();
    assert_eq!(
        builder.to_dockerfile(),
        concat!(
            "FROM alpine\n",
            "COPY [\".daytona-context/1/file\", \"/.requirements.txt\"]\n",
            "RUN python -m pip install -r /.requirements.txt\n",
        )
    );
}
