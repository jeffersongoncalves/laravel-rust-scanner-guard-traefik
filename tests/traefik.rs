use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel_rust_scanner_guard::{
    BanRequest, DenylistEntry, ScannerGuard, ScannerGuardConfig, ScannerGuardServiceProvider,
};
use laravel_rust_scanner_guard_traefik::{ScannerGuardTraefikServiceProvider, TraefikConfig};
use laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider;
use serde_json::json;

fn entry(ip: &str) -> DenylistEntry {
    DenylistEntry {
        ip: ip.into(),
        reason: "static".into(),
        expires_at: None,
    }
}

#[test]
fn dynamic_configuration_never_has_an_empty_list() {
    let config = TraefikConfig::default();
    assert_eq!(
        config.dynamic(&[entry("185.177.72.0/24"), entry("203.0.113.7")]),
        json!({"http":{"middlewares":{"scanner-guard":{"plugin":{"denyip":{"ipDenyList":["185.177.72.0/24","203.0.113.7"]}}}}}})
    );
    assert_eq!(
        config.dynamic(&[])["http"]["middlewares"]["scanner-guard"]["plugin"]["denyip"]["ipDenyList"],
        json!(["192.0.2.1"])
    );
}

fn app(db: &str, file: &str) -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("DB_CONNECTION", "primary"),
            (
                "DATABASE_URL",
                &format!("sqlite://target/traefik-{db}.sqlite?mode=rwc"),
            ),
            ("SCANNER_GUARD_TRAEFIK_ENABLED", "true"),
            ("SCANNER_GUARD_TRAEFIK_TOKEN", "secret-token"),
            ("SCANNER_GUARD_TRAEFIK_FILE", file),
        ]))
        .with_providers(|providers| {
            providers.add(VisitorFingerprintServiceProvider);
            providers.add(ScannerGuardServiceProvider);
            providers.add(ScannerGuardTraefikServiceProvider);
        })
        .with_config(|config, _| {
            config.section_mut::<ScannerGuardConfig>().sync_on_ban = false;
        })
        .refresh_database()
        .create()
}

#[tokio::test]
async fn the_endpoint_needs_the_token_and_the_sink_writes_the_file() {
    let dir = std::env::temp_dir().join(format!("sg-traefik-{}", std::process::id()));
    let file = dir.join("scanner-guard.yml");
    let app = app("endpoint", file.to_str().unwrap());

    app.get("/scanner-guard/traefik").await.assert_status(403);
    app.get("/scanner-guard/traefik")
        .header("authorization", "Bearer wrong")
        .await
        .assert_status(403);

    app.scope(async || {
        let guard = app.resolve::<ScannerGuard>().await;
        guard
            .ban(BanRequest::new("203.0.113.7", "scanner_path", "x"))
            .await
            .unwrap();
        assert!(guard.sync_denylist().await.unwrap().is_empty());
    })
    .await;

    let response = app
        .get("/scanner-guard/traefik")
        .header("authorization", "Bearer secret-token")
        .await;
    response.assert_ok();
    assert_eq!(
        response.json()["http"]["middlewares"]["scanner-guard"]["plugin"]["denyip"]["ipDenyList"],
        json!(["203.0.113.7"])
    );

    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(
        written["http"]["middlewares"]["scanner-guard"]["plugin"]["denyip"]["ipDenyList"],
        json!(["203.0.113.7"])
    );
    let _ = std::fs::remove_dir_all(&dir);
}
