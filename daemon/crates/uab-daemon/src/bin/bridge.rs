use std::process::{Command, ExitCode};

/// Unified `bridge` CLI wrapper that delegates directly to sibling `uab-daemon`
/// with zero binary duplication or target-overlap warnings.
fn main() -> ExitCode {
    let exe = std::env::current_exe().ok();
    let target = exe
        .as_ref()
        .and_then(|p| p.parent())
        .map(|dir| {
            let name = if cfg!(windows) {
                "uab-daemon.exe"
            } else {
                "uab-daemon"
            };
            dir.join(name)
        })
        .filter(|p| p.exists())
        .unwrap_or_else(|| {
            std::path::PathBuf::from(if cfg!(windows) {
                "uab-daemon.exe"
            } else {
                "uab-daemon"
            })
        });

    let args: Vec<String> = std::env::args().skip(1).collect();
    match Command::new(&target).args(&args).status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(err) => {
            eprintln!("Failed to invoke {}: {}", target.display(), err);
            ExitCode::FAILURE
        }
    }
}
