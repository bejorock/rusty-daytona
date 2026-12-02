//! Pack-composition regressions using only synthetic files and loopback listeners.
use super::*;
use crate::{DaytonaConfig, ImageBuilder};
use std::{fs, os::unix::fs::symlink, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "synthetic-pack-key";

async fn fixture() -> (TcpListener, TcpListener, String, DaytonaClient) {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", storage.local_addr().unwrap());
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("http://{}/prefix", platform.local_addr().unwrap())),
        },
        WATCH,
        65_536,
    )
    .unwrap();
    (platform, storage, origin, client)
}

async fn assert_no_traffic(platform: &TcpListener, storage: &TcpListener) {
    let idle = Duration::from_millis(100);
    let (p, s) = tokio::join!(
        timeout(idle, platform.accept()),
        timeout(idle, storage.accept())
    );
    assert!(p.is_err(), "unexpected platform connection");
    assert!(s.is_err(), "unexpected storage connection");
}

#[tokio::test]
async fn replaced_source_returns_original_pack_error_without_requests() {
    timeout(WATCH, async {
        let (platform, storage, origin, client) = fixture().await;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("private-source");
        fs::write(&source, b"original").unwrap();
        let builder = ImageBuilder::from_registry("alpine")
            .unwrap()
            .add_local_file(&source, "/private-destination")
            .unwrap();
        // Keep the old inode alive, so replacement cannot reuse its identity.
        fs::rename(&source, temp.path().join("retained")).unwrap();
        fs::write(&source, b"replacement").unwrap();
        let expected = builder.pack_local_context().unwrap_err();
        assert_eq!(expected, Error::Transport);
        let actual = client
            .request_image_build_from_builder_context(
                &builder,
                &origin,
                ImageBuildOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(actual, expected);
        let diagnostic = format!("{actual:?} {actual}");
        for secret in [KEY, "private-source", "private-destination"] {
            assert!(!diagnostic.contains(secret));
        }
        assert_no_traffic(&platform, &storage).await;
    })
    .await
    .expect("pack test watchdog elapsed");
}

#[tokio::test]
async fn unsafe_nested_symlink_returns_original_pack_error_without_requests() {
    timeout(WATCH, async {
        let (platform, storage, origin, client) = fixture().await;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("tree");
        fs::create_dir(&source).unwrap();
        let builder = ImageBuilder::from_registry("alpine")
            .unwrap()
            .add_local_dir(&source, "/app")
            .unwrap();
        // The builder is valid at declaration; selected nested links fail at pack.
        symlink("missing-target", source.join("unsafe-link")).unwrap();
        let expected = builder.pack_local_context().unwrap_err();
        assert_eq!(expected, Error::InvalidConfig);
        let actual = client
            .request_image_build_from_builder_context(
                &builder,
                &origin,
                ImageBuildOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(actual, expected);
        assert!(!format!("{actual:?} {actual}").contains("unsafe-link"));
        assert_no_traffic(&platform, &storage).await;
    })
    .await
    .expect("pack test watchdog elapsed");
}

#[tokio::test]
async fn post_pack_expiry_wins_for_success_and_real_pack_failure() {
    timeout(WATCH, async {
        let (platform, storage, origin, client) = fixture().await;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("payload");
        fs::write(&source, b"explicit source measured by pack").unwrap();
        let builder = ImageBuilder::from_registry("alpine")
            .unwrap()
            .add_local_file(&source, "/app/payload")
            .unwrap();
        let packed = builder.pack_local_context().unwrap();
        assert!(!packed.is_empty());
        assert!(packed
            .windows(b"explicit source measured by pack".len())
            .any(|window| window == b"explicit source measured by pack"));
        let expired = client
            .request_builder_context_expiring_after_pack(
                &builder,
                &origin,
                ImageBuildOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(expired, Error::WaitTimeout);
        assert_no_traffic(&platform, &storage).await;

        fs::rename(&source, temp.path().join("retained")).unwrap();
        fs::write(&source, b"replacement").unwrap();
        let direct = builder.pack_local_context().unwrap_err();
        assert_eq!(direct, Error::Transport);
        let timely = client
            .request_image_build_from_builder_context(
                &builder,
                &origin,
                ImageBuildOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(timely, direct);
        let expired_failure = client
            .request_builder_context_expiring_after_pack(
                &builder,
                &origin,
                ImageBuildOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(expired_failure, Error::WaitTimeout);
        assert_no_traffic(&platform, &storage).await;
    })
    .await
    .expect("pack deadline test watchdog elapsed");
}
