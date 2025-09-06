use std::{str::FromStr, sync::Arc};

use clap::{Parser, Subcommand};
use tracing::info;
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};
use veilid_core::{
    CRYPTO_KIND_VLD0, DHTSchema, TypedRecordKey, VeilidAPI, VeilidConfig, VeilidConfigLogLevel,
    VeilidConfigProtectedStore, VeilidConfigTableStore, VeilidLayerFilter, VeilidUpdate,
    api_startup_config,
};

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long, action = clap::ArgAction::Count)]
    debug: u8,
}

#[derive(Subcommand)]
enum Commands {
    Serve { msg: String },
    Get { key: String },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Parse the command line
    let cli = Cli::parse();

    // Set up exit handler
    let (done_send, done_recv) = tokio::sync::mpsc::channel(1);
    ctrlc::set_handler(move || {
        let _ = done_send.try_send(());
    })
    .expect("Error setting Ctrl-C handler");

    // Set up some basic Veilid terminal logging
    setup_veilid_terminal_logging(cli.debug);
    // Set up a config for this application
    let exe_dir = std::env::current_exe()
        .map(|x| x.parent().map(|p| p.to_owned()))
        .ok()
        .flatten()
        .unwrap_or(".".into());

    let config = VeilidConfig {
        program_name: "Veilid DHT example".into(),
        protected_store: VeilidConfigProtectedStore {
            // IMPORTANT: don't do this in production
            // This avoids prompting for a password and is insecure
            always_use_insecure_storage: true,
            directory: exe_dir
                .join(".veilid/protected_store")
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        },
        table_store: VeilidConfigTableStore {
            directory: exe_dir
                .join(".veilid/table_store")
                .to_string_lossy()
                .to_string(),
            ..Default::default()
        },
        ..Default::default()
    };

    match cli.command {
        Commands::Serve { msg } => serve(msg, config, done_recv).await,
        Commands::Get { key } => get(key, config).await,
    }
}

async fn serve(
    msg: String,
    config: VeilidConfig,
    mut done_recv: tokio::sync::mpsc::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = config.clone();
    config.namespace = "serve".into();
    veilid_api_scope(update_callback, config, |veilid_api| async move {
        let routing_ctx = veilid_api.routing_context()?;
        let schema = DHTSchema::dflt(1)?;
        let crypto = veilid_api.crypto()?;
        let crypto_system = crypto
            .get(CRYPTO_KIND_VLD0)
            .ok_or("can't get crypto system")?;
        let owner_keypair = crypto_system.generate_keypair();

        let record_desc = routing_ctx
            .create_dht_record(schema, Some(owner_keypair), Some(CRYPTO_KIND_VLD0))
            .await?;

        println!(
            "use 'cargo run -- get {}' to read the value",
            record_desc.key().value
        );

        routing_ctx
            .set_dht_value(*record_desc.key(), 0, msg.as_bytes().to_vec(), None)
            .await?;

        loop {
            tokio::select! {
                _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {},
                _ = done_recv.recv() => { break; }
            }
        }

        Ok(())
    })
    .await
}

async fn get(key: String, config: VeilidConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = config.clone();
    config.namespace = "get".into();
    veilid_api_scope(update_callback, config, |veilid_api| async move {
        let routing_ctx = veilid_api.routing_context()?;

        let key = TypedRecordKey::from_str(&key)?;
        let record_desc = routing_ctx.open_dht_record(key, None).await?;

        let value = routing_ctx
            .get_dht_value(*record_desc.key(), 0, false)
            .await?;
        println!("{:?}", value);
        Ok(())
    })
    .await
}

fn setup_veilid_terminal_logging(debug: u8) {
    // Set up logging
    let subscriber = tracing_subscriber::Registry::default();
    let mut layers = Vec::new();
    let mut fields_to_strip = std::collections::HashSet::<&'static str>::new();
    fields_to_strip.insert(veilid_core::VEILID_LOG_KEY_FIELD);

    let filter = VeilidLayerFilter::new(
        if debug == 1 {
            VeilidConfigLogLevel::Info
        } else if debug == 2 {
            VeilidConfigLogLevel::Debug
        } else if debug >= 3 {
            VeilidConfigLogLevel::Trace
        } else {
            VeilidConfigLogLevel::Warn
        },
        &[],
        None,
    );
    let layer = tracing_subscriber::fmt::Layer::new()
        .compact()
        .map_fmt_fields(|f| veilid_core::FmtStripFields::new(f, fields_to_strip.clone()))
        .with_writer(std::io::stdout)
        .with_filter(filter.clone());
    layers.push(layer.boxed());
    let subscriber = subscriber.with(layers);

    subscriber
        .try_init()
        .map_err(|e| e.to_string())
        .expect("failed to initialize logging");
}

async fn wait_for_public_internet_ready(api: &VeilidAPI) {
    info!("wait_for_public_internet_ready");
    loop {
        let state = api.get_state().await.unwrap();
        if state.attachment.public_internet_ready {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    }
    info!("wait_for_public_internet_ready, done");
}

async fn veilid_api_scope<'a, F: Future<Output = Result<T, Box<dyn std::error::Error>>>, T>(
    update_callback: impl Fn(VeilidUpdate) + Send + Sync + 'static,
    veilid_config: VeilidConfig,
    scope: impl FnOnce(VeilidAPI) -> F + Send + Sync + 'a,
) -> Result<T, Box<dyn std::error::Error>> {
    // Startup Veilid node
    // Note: future is boxed due to its size and our aggressive clippy lints
    let veilid_api = Box::pin(api_startup_config(Arc::new(update_callback), veilid_config)).await?;

    // Attach to the network
    veilid_api.attach().await?;
    wait_for_public_internet_ready(&veilid_api).await;

    // Operate the Veilid node inside a scope
    let res = scope(veilid_api.clone()).await;

    // Clean shutdown
    veilid_api.shutdown().await;

    // Return result
    res
}

fn update_callback(update: VeilidUpdate) {
    match update {
        VeilidUpdate::Log(_veilid_log) => {}
        VeilidUpdate::AppMessage(veilid_app_message) => {
            let msg = String::from_utf8_lossy(veilid_app_message.message());
            println!("AppMessage received: {msg}");
        }
        VeilidUpdate::AppCall(_veilid_app_call) => {}
        VeilidUpdate::Attachment(_veilid_state_attachment) => {}
        VeilidUpdate::Network(_veilid_state_network) => {}
        VeilidUpdate::Config(_veilid_state_config) => {}
        VeilidUpdate::RouteChange(veilid_route_change) => {
            // XXX: If this happens, the route is dead, and a new one should be generated and
            // exchanged. This will no longer be necessary after DHT Route Autopublish is implemented
            println!("{veilid_route_change:?}");
        }
        VeilidUpdate::ValueChange(_veilid_value_change) => {}
        VeilidUpdate::Shutdown => {}
    }
}
