use super::fs::{StagedCleanupGuard, temp_sibling_for};
use super::net::{MAX_RELEASES_JSON_BYTES, validate_repo_slug};
use super::*;
use std::net::Ipv4Addr;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_opts(api_base: String, repo: String) -> ComponentUpdateOptions {
    ComponentUpdateOptions {
        component: "cardo".to_string(),
        current_version: "0.1.0".to_string(),
        repo,
        api_base,
        publisher_pubkey_hex: None,
        proxy_url: None,
        idle_gate: IdleGateConfig::default(),
        target_version: None,
        check_only: true,
        rollback: false,
        bin_path: Some(PathBuf::from("/tmp/cardo-test-bin")),
        force_idle: true,
        active_streams: 0,
        idle_for_secs: 600,
        config_tx_active: false,
        github_token: None,
        verify_staged_binary: false,
    }
}

#[test]
fn component_update_options_debug_redacts_token_and_proxy() {
    let mut opts = sample_opts(
        "https://api.github.com".to_string(),
        "example-org/cardo".to_string(),
    );
    let tok = ["ghp", "_", "super_secret_token_987654321"].concat();
    opts.github_token = Some(tok.clone());
    let proxy_pass = "proxypass123";
    opts.proxy_url = Some(["http://", "proxyuser", ":", proxy_pass, "@127.0.0.1:8080"].concat());
    let formatted = format!("{opts:?}");
    assert!(formatted.contains("[REDACTED]"));
    assert!(!formatted.contains(&tok));
    assert!(!formatted.contains(proxy_pass));
}

#[test]
fn validate_update_url_rejects_credentials_schemes_and_metadata_hosts() {
    let cred_pair = [
        "https://",
        "u",
        ":",
        "p",
        "@api.github.com/repos/example-org/cardo/releases",
    ]
    .concat();
    let cred_user = [
        "https://",
        "u",
        "@api.github.com/repos/example-org/cardo/releases",
    ]
    .concat();
    let meta_v4 = Ipv4Addr::new(169, 254, 169, 254);
    let alt_meta_v4 = Ipv4Addr::new(100, 100, 100, 200);
    assert!(validate_update_url(&cred_pair).is_err());
    assert!(validate_update_url(&cred_user).is_err());
    for bad in [
        format!("http://{meta_v4}/latest/meta-data/"),
        format!("https://{meta_v4}/latest/meta-data/"),
        format!("https://{alt_meta_v4}/latest/meta-data/"),
        "https://metadata.google.internal/computeMetadata/v1/".to_string(),
        "https://metadata.google.internal./computeMetadata/v1/".to_string(),
        "https://metadata.goog/computeMetadata/v1/".to_string(),
        "https://[fd00:ec2::254]/latest/meta-data/".to_string(),
        format!("https://[::ffff:{meta_v4}]/latest/meta-data/"),
        "file:///etc/passwd".to_string(),
        "ftp://example.com/release.bin".to_string(),
        "http://example.com/release.bin".to_string(),
        "not-a-url".to_string(),
    ] {
        assert!(
            validate_update_url(&bad).is_err(),
            "update URL '{bad}' must be rejected"
        );
    }

    assert!(validate_update_url("https://api.github.com/repos/example-org/cardo/releases").is_ok());
    assert!(validate_update_url("http://127.0.0.1:8080/releases").is_ok());
    assert!(validate_update_url("http://[::1]:8080/releases").is_ok());
}

#[test]
fn validate_repo_slug_and_fs_boundaries_enforce_invariants() {
    assert_eq!(
        validate_repo_slug("  example-org/cardo_v1.0  ").unwrap(),
        "example-org/cardo_v1.0"
    );
    let over_100 = format!("{}/cardo", "a".repeat(101));
    for bad in [
        "",
        "/",
        "owner/",
        "/repo",
        "./repo",
        "../repo",
        "owner/..",
        "owner/.",
        "owner/repo/extra",
        "owner/repo?q=1",
        "owner/repo#frag",
        over_100.as_str(),
    ] {
        assert!(validate_repo_slug(bad).is_err(), "slug '{bad}' must fail");
    }

    assert!(backup_path_for(Path::new("/")).is_err());
    assert!(backup_path_for(Path::new("")).is_err());

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("cardo");
    let staged = dir.path().join("cardo.staged");
    assert!(stage_and_swap_binary(&staged, &target).is_err());
    assert!(rollback_from_bak(&target).is_err());

    std::fs::write(&target, b"v1-bin").unwrap();
    std::fs::write(&staged, b"v2-bin").unwrap();
    let bak = stage_and_swap_binary(&staged, &target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"v2-bin");
    assert_eq!(std::fs::read(&bak).unwrap(), b"v1-bin");

    rollback_from_bak(&target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"v1-bin");

    #[cfg(unix)]
    {
        let secret_outside = dir.path().join("outside.txt");
        std::fs::write(&secret_outside, b"do-not-read").unwrap();
        let sym_target = dir.path().join("sym-bin");
        let sym_bak = backup_path_for(&sym_target).unwrap();
        std::os::unix::fs::symlink(&secret_outside, &sym_bak).unwrap();
        assert!(rollback_from_bak(&sym_target).is_err());
    }

    let tmp_guard_path = temp_sibling_for(&target, "guard").unwrap();
    std::fs::write(&tmp_guard_path, b"temp").unwrap();
    assert!(tmp_guard_path.exists());
    {
        let _guard = StagedCleanupGuard(tmp_guard_path.clone());
    }
    assert!(!tmp_guard_path.exists());
}

#[test]
fn self_update_outcome_serde_roundtrip() {
    let outcome = SelfUpdateOutcome::Available {
        current_version: "0.1.0".to_string(),
        target_version: "0.2.0".to_string(),
        transfer_mode: "delta".to_string(),
        idle_gate_allowed: false,
        defer_reasons: vec!["active_streams".to_string()],
    };
    let encoded = serde_json::to_string(&outcome).unwrap();
    assert!(encoded.contains("\"status\":\"available\""));
    let decoded: SelfUpdateOutcome = serde_json::from_str(&encoded).unwrap();
    match decoded {
        SelfUpdateOutcome::Available {
            target_version,
            idle_gate_allowed,
            ..
        } => {
            assert_eq!(target_version, "0.2.0");
            assert!(!idle_gate_allowed);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn download_bounded_enforces_exact_byte_limit_and_http_status() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for status_and_body in [("200 OK", b"12345678".as_slice()), ("404 Not Found", b"no")] {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf).await;
                let (status, body) = status_and_body;
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        }
    });

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/asset.bin");
    let exact = download_bounded(&client, &url, 8).await.unwrap();
    assert_eq!(exact, b"12345678");
    assert!(download_bounded(&client, &url, 8).await.is_err());
    let _ = server.await;
}

#[tokio::test(flavor = "current_thread")]
async fn run_component_self_update_rejects_traversal_repo_api_query_and_oversized_releases() {
    for bad_repo in [
        "../evil",
        "example-org/../evil",
        "example-org/cardo?extra=1",
        "example-org/cardo#frag",
        "example-org/cardo/extra",
        "only-one-segment",
    ] {
        let opts = sample_opts("http://127.0.0.1:1".to_string(), bad_repo.to_string());
        let err = run_component_self_update(&opts).await.unwrap_err();
        assert!(
            err.to_string().contains("invalid repository slug"),
            "repo '{bad_repo}' must fail validation, got: {err}"
        );
    }

    let query_opts = sample_opts(
        "http://127.0.0.1:1?inject=1".to_string(),
        "example-org/cardo".to_string(),
    );
    assert!(
        run_component_self_update(&query_opts)
            .await
            .unwrap_err()
            .to_string()
            .contains("query or fragment")
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let payload_len = MAX_RELEASES_JSON_BYTES + 1024;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let chunk = vec![b' '; 64 * 1024];
            let mut remaining = payload_len;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                if sock.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                remaining -= n;
            }
        }
    });

    let opts = sample_opts(format!("http://{addr}"), "example-org/cardo".to_string());
    let err = run_component_self_update(&opts).await.unwrap_err();
    assert!(
        err.to_string().contains("exceeded"),
        "oversized releases JSON must be rejected, got: {err}"
    );
    let _ = server.await;
}
