use std::{path::PathBuf, process::ExitCode};

use qore_relay::Config;
use tracing::{Level, error};
use tracing_subscriber::{filter::Targets, prelude::*};

const USAGE: &str = "\
usage: qore-relay [--config <relay.toml>] [run | fingerprint | token]

  run          serve (the default)
  fingerprint  print the tunnel certificate's SHA-256, making the certificate first if needed
  token        print a new random token for `tokens`

The config is --config, else $QORE_RELAY_CONFIG, else ./relay.toml when there is one; QORE_RELAY_<KEY> variables
override its keys. Logs: RUST_LOG (e.g. `info`, `qore_relay=debug,quinn=warn`).";

#[tokio::main]
async fn main() -> ExitCode {
    let filter = std::env::var("RUST_LOG")
        .ok()
        .and_then(|s| s.parse::<Targets>().ok())
        .unwrap_or_else(|| Targets::new().with_default(Level::INFO));
    tracing_subscriber::registry().with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr)).with(filter).init();

    let mut config_path = std::env::var_os("QORE_RELAY_CONFIG").map(PathBuf::from);
    let mut command = String::from("run");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => match args.next() {
                Some(path) => config_path = Some(path.into()),
                None => return usage(),
            },
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "run" | "fingerprint" | "token" => command = arg,
            _ => return usage(),
        }
    }
    if command == "token" {
        println!("{}", qore_relay::new_token());
        return ExitCode::SUCCESS;
    }
    let config = match Config::load(config_path.as_deref()) {
        Ok(config) => config,
        Err(e) => {
            error!("config: {e}");
            return ExitCode::FAILURE;
        }
    };
    if command == "fingerprint" {
        return match qore_relay::fingerprint(&config) {
            Ok(fingerprint) => {
                println!("{fingerprint}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                error!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    let relay = match qore_relay::start(config).await {
        Ok(relay) => relay,
        Err(e) => {
            error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    wait_for_signal().await;
    relay.shutdown().await;
    ExitCode::SUCCESS
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
