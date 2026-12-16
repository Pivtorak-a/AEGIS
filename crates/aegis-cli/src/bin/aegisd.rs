//! Single-task local authority. Never runs arbitrary commands from the socket.
#[cfg(target_os = "linux")]
#[path = "../authority.rs"]
mod authority;
#[cfg(target_os = "linux")]
#[path = "../isolation.rs"]
mod isolation;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    match authority::run() {
        Ok(()) => return std::process::ExitCode::SUCCESS,
        Err(error) => eprintln!("aegisd: {error}"),
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("aegisd requires Linux peer credentials and namespaces");
    std::process::ExitCode::FAILURE
}
