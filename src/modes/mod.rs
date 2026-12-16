use crate::cli::{Cli, Commands, TrimrouterSubcommands};
use crate::init::system::RealSystem;
use clap::Parser;
use log::error;
use std::process::exit;
use std::sync::Arc;
use tokio::runtime::Builder;

pub mod modprobe;
pub mod worker;

fn run_init_runtime() {
    let rt = match Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            error!("[init] Failed to create Tokio runtime: {}", e);
            exit(1);
        }
    };
    let sys = Arc::new(RealSystem);
    rt.block_on(crate::init::run_as_init(sys));
}

fn run_modprobe_and_exit(module_name: String, params: Vec<String>) -> ! {
    if let Err(e) = modprobe::run_as_modprobe(module_name, params) {
        error!("[modprobe] ERROR: {}", e);
        exit(1);
    }
    exit(0);
}

pub fn run(args: Vec<String>) {
    crate::logging::init_early_logging();
    // Parse using the multicall-enabled Cli before creating any Tokio runtime so
    // sandboxed workers drop privileges and install seccomp while single-threaded.
    let cli = match Cli::try_parse_from(&args) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to parse arguments: {}", e);
            exit(1);
        }
    };

    match cli.command {
        Some(Commands::Init { .. }) | Some(Commands::Trimrouter { sub: None }) | None => {
            run_init_runtime();
        }
        Some(Commands::Worker { service })
        | Some(Commands::Trimrouter {
            sub: Some(TrimrouterSubcommands::Worker { service }),
        }) => {
            worker::run_worker(service);
        }
        Some(Commands::Modprobe {
            module_name,
            params,
            ..
        })
        | Some(Commands::Trimrouter {
            sub:
                Some(TrimrouterSubcommands::Modprobe {
                    module_name,
                    params,
                    ..
                }),
        }) => {
            run_modprobe_and_exit(module_name, params);
        }
    }
}
