//! Translate a [`Policy`] into a Landlock ruleset.

use crate::policy::Policy;
use anyhow::{Context, Result};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, Scope,
};
use std::path::Path;

/// The newest ABI this build knows about. The landlock crate downgrades
/// best-effort to whatever the running kernel supports; [`crate::probe`] tells
/// us which ABI that is so the report and the seccomp layer can compensate.
const TARGET_ABI: ABI = ABI::V10;

/// Build the ruleset in the parent. It is applied in the child with
/// `restrict_self` just before `execve`.
pub fn build(policy: &Policy) -> Result<RulesetCreated> {
    let mut handled = AccessFs::from_all(TARGET_ABI);
    if policy.unix_connect {
        // Leaving ResolveUnix unhandled means Landlock does not restrict it.
        handled &= !BitFlags::from(AccessFs::ResolveUnix);
    }
    let mut ruleset = Ruleset::default().handle_access(handled)?;
    if !policy.network {
        // No rules for ports are added, so every TCP (and on ABI 10, UDP)
        // bind and connect is denied.
        ruleset = ruleset.handle_access(AccessNet::from_all(TARGET_ABI))?;
    }
    ruleset = ruleset.scope(Scope::from_all(TARGET_ABI))?;
    let mut created = ruleset.create()?;

    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let read_exec = AccessFs::from_read(TARGET_ABI);
    let write = handled;
    let device = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev;

    for p in &policy.read_exec {
        created = add(created, p, read_exec)?;
    }
    for p in &policy.read {
        created = add(created, p, read)?;
    }
    for p in &policy.write {
        created = add(created, p, write)?;
    }
    for p in &policy.devices {
        created = add(created, p, device)?;
    }
    Ok(created)
}

fn add(created: RulesetCreated, path: &Path, access: BitFlags<AccessFs>) -> Result<RulesetCreated> {
    // Missing paths are skipped: the default policy names directories that only
    // exist on some distributions (/nix/store, /lib32, ...).
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(created);
    };
    let access = if meta.is_dir() {
        access
    } else {
        access & AccessFs::from_file(TARGET_ABI)
    };
    let fd = PathFd::new(path).with_context(|| format!("opening {}", path.display()))?;
    created
        .add_rule(PathBeneath::new(fd, access))
        .with_context(|| format!("adding Landlock rule for {}", path.display()))
}
