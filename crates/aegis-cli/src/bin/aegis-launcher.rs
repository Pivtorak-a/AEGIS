//! Single-task local launcher. Never runs arbitrary commands from the socket.
#[cfg(target_os = "linux")]
#[path = "../launcher.rs"]
mod launcher;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    match launcher::run() {
        Ok(()) => return std::process::ExitCode::SUCCESS,
        Err(error) => eprintln!("aegis-launcher: {error}"),
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("aegis-launcher requires Linux peer credentials and namespaces");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
#[path = "../isolation.rs"]
mod isolation;
