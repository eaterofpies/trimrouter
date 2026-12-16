use crate::init::kmod::load_module_with_dependencies_and_params;
use log::info;
use std::io;

pub fn run_as_modprobe(module_name: String, params: Vec<String>) -> Result<(), io::Error> {
    info!("[modprobe] Request to load module: {}", module_name);
    if !load_module_with_dependencies_and_params(&module_name, &params) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Failed to load kernel module '{}'", module_name),
        ));
    }
    Ok(())
}
