use cardo_core::config::{AuthSchemeRequirement, CardoConfig, UpstreamAuthMode};

#[test]
fn cardo_example_yaml_commented_9_plus_5_cutover_template_validates() {
    let raw = include_str!("../../../cardo.example.yaml");
    // Ensure base cardo.example.yaml still validates cleanly
    let _base = CardoConfig::load_from_yaml_str(raw).expect("base cardo.example.yaml");

    // Extract commented cutover block, splice into ai_pipe, and validate
    let start = raw
        .find("# CUTOVER_TEMPLATE_START")
        .expect("CUTOVER_TEMPLATE_START marker");
    let end = raw
        .find("# CUTOVER_TEMPLATE_END")
        .expect("CUTOVER_TEMPLATE_END marker");
    let block = raw[start..end]
        .lines()
        .skip(1)
        .map(|l| l.strip_prefix("# ").unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");

    let up_idx = block.find("  upstreams_extra:\n").expect("upstreams_extra");
    let mp_idx = block
        .find("  mcp_profiles_cutover:\n")
        .expect("mcp_profiles_cutover");
    let extra_upstreams = &block[up_idx + "  upstreams_extra:\n".len()..mp_idx];
    let extra_profiles = &block[mp_idx + "  mcp_profiles_cutover:\n".len()..];

    let mut merged = raw.replace(
        "    - id: \"model-gateway-local\"",
        &format!("{extra_upstreams}    - id: \"model-gateway-local\""),
    );
    merged = merged.replace(
        "  model_aliases:",
        &format!("{extra_profiles}\n  model_aliases:"),
    );

    let cfg = CardoConfig::load_from_yaml_str(&merged)
        .expect("merged 9+5 cutover template must validate");
    let paths: Vec<&str> = cfg
        .ai_pipe
        .mcp_profiles
        .iter()
        .map(|p| p.path.as_str())
        .collect();
    for required in [
        "/mcp",
        "/mcp/nmem",
        "/mcp/memory",
        "/gemini/nmem/mcp",
        "/agy/nmem/mcp",
        "/gemini/patch-verify/mcp",
        "/search/mcp",
        "/gemini-orchestrator/mcp",
        "/nmem/mcp",
        "/memory/mcp",
    ] {
        assert!(paths.contains(&required), "missing {required}");
    }
    for retired in ["/mcp/ov", "/gemini/memory/mcp", "/gemini/animus/mcp"] {
        assert!(
            !paths.contains(&retired),
            "retired route {retired} must not exist"
        );
    }

    let patch_verify_upstream = cfg
        .ai_pipe
        .upstreams
        .iter()
        .find(|u| u.id == "patch-verify-local")
        .expect("patch-verify-local upstream");
    assert_eq!(patch_verify_upstream.url, "http://127.0.0.1:18087/mcp");
    assert_eq!(
        patch_verify_upstream.auth_mode,
        UpstreamAuthMode::HeaderInject
    );
    assert_eq!(
        patch_verify_upstream.auth_header.as_deref(),
        Some("X-Internal-Gateway-Token")
    );

    let patch_verify_profile = cfg
        .ai_pipe
        .mcp_profiles
        .iter()
        .find(|p| p.id == "gemini-patch-verify")
        .expect("gemini-patch-verify profile");
    assert_eq!(
        patch_verify_profile.auth_scheme,
        AuthSchemeRequirement::OAuth21
    );
    assert!(
        patch_verify_profile
            .strip_headers
            .iter()
            .any(|h| h == "origin"),
        "gemini-patch-verify strip_headers must contain origin"
    );
}
