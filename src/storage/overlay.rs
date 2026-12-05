use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::SandboxLayout;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct OverlayMountSpec {
    pub lower_dirs: Vec<PathBuf>,
    pub upper_dir: Option<PathBuf>,
    pub work_dir: Option<PathBuf>,
    pub target_merged: PathBuf,
    pub rootless_userxattr: bool,
}

impl OverlayMountSpec {
    pub fn build(
        layout: &SandboxLayout,
        effective_base_rootfs: &Path,
        writable_rootfs: bool,
        is_rootless: bool,
    ) -> Result<Self> {
        // Always include `sealed_bins` on top of `effective_base_rootfs` so:
        // 1) Bound/installed CLIs always shadow base rootfs binaries with dedicated read-only inodes;
        // 2) `lower_dirs.len() >= 2` is always satisfied for kernel read-only overlayfs mounts without upperdir.
        let lower_dirs = vec![
            layout.sealed_bins_dir(),
            effective_base_rootfs.to_path_buf(),
        ];

        for p in &lower_dirs {
            validate_overlay_path(p)?;
        }

        let (upper_dir, work_dir) = if writable_rootfs {
            validate_overlay_path(&layout.upper_dir())?;
            validate_overlay_path(&layout.work_dir())?;
            (Some(layout.upper_dir()), Some(layout.work_dir()))
        } else {
            (None, None)
        };

        Ok(Self {
            lower_dirs,
            upper_dir,
            work_dir,
            target_merged: layout.merged_dir(),
            rootless_userxattr: is_rootless,
        })
    }

    pub fn set_upper_work_override(&mut self, up: PathBuf, wk: PathBuf) -> Result<()> {
        validate_overlay_path(&up)?;
        validate_overlay_path(&wk)?;
        self.upper_dir = Some(up);
        self.work_dir = Some(wk);
        Ok(())
    }

    pub fn mount_options_string(&self) -> String {
        let lowers = self
            .lower_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":");

        let mut opts = format!("lowerdir={lowers}");
        if let (Some(up), Some(wk)) = (&self.upper_dir, &self.work_dir) {
            opts.push_str(&format!(
                ",upperdir={},workdir={}",
                up.display(),
                wk.display()
            ));
        }
        if self.rootless_userxattr {
            opts.push_str(",userxattr");
        }
        opts
    }
}

fn validate_overlay_path(p: &Path) -> Result<()> {
    let s = p.to_str().ok_or_else(|| {
        SandboxError::new(
            ErrorCode::InvalidArgument,
            format!(
                "sandbox path '{}' is not valid UTF-8 for Linux OverlayFS",
                p.display()
            ),
        )
    })?;
    if s.contains(':') || s.contains(',') || s.contains('\\') || s.contains('\0') {
        return Err(SandboxError::new(
            ErrorCode::InvalidArgument,
            format!(
                "sandbox path '{}' contains reserved OverlayFS mount option characters (':', ',', '\\\\', or NUL)",
                p.display()
            ),
        ));
    }
    Ok(())
}
