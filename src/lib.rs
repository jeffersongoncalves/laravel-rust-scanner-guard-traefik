//! Traefik integration for `laravel-rust-scanner-guard`: the denylist as a Traefik dynamic
//! configuration (a `denyip` plugin middleware), written to a file for the file provider or
//! served to the HTTP provider.

use std::path::PathBuf;

use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::{Container, Inject, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::{IntoResponse, Request, Response};
use laravel_rust_scanner_guard::{
    DenylistEntry, DenylistSink, ScannerGuard, SinkFuture, sync_file,
};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraefikConfig {
    /// `SCANNER_GUARD_TRAEFIK_ENABLED`: register the GET endpoint. Default false.
    pub enabled: bool,
    /// `SCANNER_GUARD_TRAEFIK_PATH`, default `scanner-guard/traefik`.
    pub path: String,
    /// `SCANNER_GUARD_TRAEFIK_TOKEN`: required bearer token; none = the endpoint always answers 403.
    pub token: Option<String>,
    /// `SCANNER_GUARD_TRAEFIK_FILE`: the file provider's file. Set = [`TraefikFileSink`] is added.
    pub file: Option<PathBuf>,
    /// `SCANNER_GUARD_TRAEFIK_MIDDLEWARE`: name routers reference (`scanner-guard@file`).
    pub middleware: String,
    /// `SCANNER_GUARD_TRAEFIK_PLUGIN`: key under `experimental.plugins`, default `denyip`.
    pub plugin: String,
    /// `SCANNER_GUARD_TRAEFIK_LIST_KEY`: the plugin's IP list option, default `ipDenyList`.
    pub list_key: String,
    /// Served when nothing is banned (denyip refuses an empty list): TEST-NET-1, never a client.
    pub placeholder: String,
}

impl Default for TraefikConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "scanner-guard/traefik".into(),
            token: None,
            file: None,
            middleware: "scanner-guard".into(),
            plugin: "denyip".into(),
            list_key: "ipDenyList".into(),
            placeholder: "192.0.2.1".into(),
        }
    }
}

impl TraefikConfig {
    /// The dynamic configuration holding the deny middleware with `entries`' IPs.
    #[must_use]
    pub fn dynamic(&self, entries: &[DenylistEntry]) -> Value {
        let mut ips: Vec<&str> = entries.iter().map(|e| e.ip.as_str()).collect();
        if ips.is_empty() {
            ips.push(&self.placeholder);
        }
        let mut list = serde_json::Map::new();
        list.insert(self.list_key.clone(), json!(ips));
        let mut plugin = serde_json::Map::new();
        plugin.insert(self.plugin.clone(), Value::Object(list));
        let mut middlewares = serde_json::Map::new();
        middlewares.insert(self.middleware.clone(), json!({ "plugin": plugin }));
        json!({ "http": { "middlewares": middlewares } })
    }
}

/// Writes the dynamic configuration for Traefik's file provider (JSON, which is valid YAML). The
/// file outlives the app: when the app is down Traefik keeps the last list.
pub struct TraefikFileSink {
    config: TraefikConfig,
}

impl TraefikFileSink {
    #[must_use]
    pub fn new(config: TraefikConfig) -> Self {
        Self { config }
    }

    /// Write to `path` (or the configured file).
    ///
    /// # Errors
    ///
    /// Without a file, or when the write fails.
    pub fn write(
        &self,
        path: Option<&std::path::Path>,
        entries: &[DenylistEntry],
    ) -> laravel::Result<()> {
        let Some(path) = path.or(self.config.file.as_deref()) else {
            return Err(laravel::Error::msg(
                "No Traefik file: set SCANNER_GUARD_TRAEFIK_FILE.",
            ));
        };
        let contents = serde_json::to_string_pretty(&self.config.dynamic(entries))? + "\n";
        sync_file(path, &contents, None)
    }
}

impl DenylistSink for TraefikFileSink {
    fn name(&self) -> &str {
        "traefik"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move { self.write(None, entries) })
    }
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// `GET /{path}`, polled by Traefik's HTTP provider. 403 unless `Authorization: Bearer <token>`.
///
/// # Errors
///
/// When building the denylist fails.
pub async fn dynamic_config(
    guard: Inject<ScannerGuard>,
    request: Request,
) -> laravel::Result<Response> {
    let config = laravel::config::config().section::<TraefikConfig>().clone();
    let allowed = matches!(
        (config.token.as_deref(), request.bearer_token()),
        (Some(token), Some(sent)) if same(token, sent)
    );
    if !allowed {
        return Err(laravel::abort(403));
    }
    let entries = guard.denylist_entries().await?;
    Ok(laravel::http::Json(config.dynamic(&entries))
        .into_response()
        .with_header("cache-control", "no-store"))
}

/// `scanner-guard:traefik-write [path]`: write the file once (at boot, or by hand).
#[derive(clap::Parser)]
#[command(
    name = "scanner-guard:traefik-write",
    about = "Write the denylist as a Traefik dynamic configuration file"
)]
pub struct WriteTraefikConfigCommand {
    /// Defaults to SCANNER_GUARD_TRAEFIK_FILE.
    path: Option<PathBuf>,
}

#[laravel::console::command]
impl WriteTraefikConfigCommand {
    async fn handle(self, guard: Inject<ScannerGuard>) -> laravel::Result<()> {
        let config = laravel::config::config().section::<TraefikConfig>().clone();
        let entries = guard.denylist_entries().await?;
        TraefikFileSink::new(config).write(self.path.as_deref(), &entries)?;
        println!("Traefik file is up to date.");
        Ok(())
    }
}

/// Reads `SCANNER_GUARD_TRAEFIK_*`; registers the endpoint (when enabled), the command and, with
/// a file set, [`TraefikFileSink`].
pub struct ScannerGuardTraefikServiceProvider;

impl ServiceProvider for ScannerGuardTraefikServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let d = TraefikConfig::default();
        let filled = |name: &str| env.get::<String>(name).filter(|v| !v.trim().is_empty());
        config.set(TraefikConfig {
            enabled: env
                .get::<bool>("SCANNER_GUARD_TRAEFIK_ENABLED")
                .unwrap_or(d.enabled),
            path: filled("SCANNER_GUARD_TRAEFIK_PATH").unwrap_or(d.path),
            token: filled("SCANNER_GUARD_TRAEFIK_TOKEN"),
            file: filled("SCANNER_GUARD_TRAEFIK_FILE").map(PathBuf::from),
            middleware: filled("SCANNER_GUARD_TRAEFIK_MIDDLEWARE").unwrap_or(d.middleware),
            plugin: filled("SCANNER_GUARD_TRAEFIK_PLUGIN").unwrap_or(d.plugin),
            list_key: filled("SCANNER_GUARD_TRAEFIK_LIST_KEY").unwrap_or(d.list_key),
            placeholder: d.placeholder,
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<TraefikConfig>().clone();
        app.commands().add::<WriteTraefikConfigCommand>();
        if config.enabled {
            let path = format!("/{}", config.path.trim_matches('/'));
            // No middleware group: a machine-to-machine GET needs no session or CSRF.
            app.routing().routes(move |route| {
                route.get(&path, dynamic_config);
            });
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<TraefikConfig>().clone();
        if config.file.is_some() {
            app.resolve::<ScannerGuard>()
                .await?
                .add_sink(TraefikFileSink::new(config));
        }
        Ok(())
    }
}
