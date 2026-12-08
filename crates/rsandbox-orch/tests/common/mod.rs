use std::path::{Path, PathBuf};

pub fn bin_path(name: &str) -> PathBuf {
    let binary = Path::new(env!("CARGO_BIN_EXE_rsandboxd"))
        .with_file_name(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    assert!(binary.is_file(), "missing {} (run cargo build --workspace)", binary.display());
    binary
}
