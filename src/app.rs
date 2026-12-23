//! Command dispatch. The only module that prints and the only module that
//! decides exit codes. Values go to stdout; everything keyjar says goes to
//! stderr, and --quiet silences the non-error part of that.

use std::io::{IsTerminal, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::ExitCode;

use anyhow::{Context, bail};

use crate::cli::{Cli, Command};
use crate::crypt::{self, IdentitySource};
use crate::edit::{self, EditOutcome};
use crate::files;
use crate::name::{self, Name, Namespace};
use crate::paths;
use crate::store::{Store, WrongIdentity};
use crate::tty;

/// The single place errors become output. Every command returns a Result and
/// its message is printed here, prefixed once, with the whole `anyhow` chain.
pub fn run(cli: Cli) -> ExitCode {
    match execute(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("keyjar: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> anyhow::Result<ExitCode> {
    let quiet = cli.quiet;
    let store = Store::open(paths::store_dir(cli.store)?);
    let result = match cli.command {
        Command::Set { name, multiline } => set(&store, &name, multiline, quiet),
        Command::Get {
            name,
            force,
            newline,
        } => get(&store, &name, force, newline, quiet),
        Command::Show { name } => show(&store, &name, quiet),
        Command::Ls { prefix } => ls(&store, prefix.as_ref()),
        Command::Rm { name, force } => rm(&store, &name, force, quiet),
        Command::Mv { old, new, force } => mv(&store, &old, &new, force, quiet),
        Command::Edit { name } => edit(&store, &name, quiet),
        Command::Env { prefix } => env(&store, prefix.as_ref(), quiet),
        Command::Run { prefix, cmd } => run_cmd(&store, prefix.as_ref(), &cmd, quiet),
        Command::Rekey { force } => rekey(&store, force, quiet),
    };
    result.map_err(|err| explain_wrong_identity(&store, err))
}

/// After another store rotates, this one is left on identity.old and every
/// command fails with a bare mismatch. Replace it with the fix. Any failure
/// while looking returns the original error unchanged.
fn explain_wrong_identity(store: &Store, err: anyhow::Error) -> anyhow::Error {
    if !err.is::<WrongIdentity>() {
        return err;
    }
    let Ok(path) = paths::identity_path() else {
        return err;
    };
    let Ok(current) = crypt::load_identity(&path) else {
        return err;
    };
    let old_path = paths::identity_sibling(&path, ".old");
    match left_behind(store, &current, &old_path) {
        Ok(Some(_)) => anyhow::anyhow!(
            "this store is not fully on the current identity; keep {} and run `{}`",
            old_path.display(),
            rekey_command(store)
        ),
        Ok(None) => err,
        Err(cause) => err.context(format!("{cause:#}")),
    }
}

fn set(store: &Store, name: &Name, multiline: bool, quiet: bool) -> anyhow::Result<ExitCode> {
    let value = tty::read_secret(name.as_str(), multiline, quiet)?;
    let identity = identity(store, quiet)?;
    store.write(
        name,
        &identity.recipient(),
        &crypt::encrypt(&identity, &value)?,
    )?;
    notice(quiet, format_args!("stored {name}"));
    Ok(ExitCode::SUCCESS)
}

fn get(
    store: &Store,
    name: &Name,
    force: bool,
    newline: bool,
    quiet: bool,
) -> anyhow::Result<ExitCode> {
    if let Some(refusal) = get_refusal(std::io::stdout().is_terminal(), force) {
        bail!("{refusal}");
    }
    let value = read_entry(store, name, quiet)?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&value)?;
    if newline {
        stdout.write_all(b"\n")?;
    }
    // Errors in the flush at exit are ignored, and a full disk shows up there.
    stdout.flush()?;
    Ok(ExitCode::SUCCESS)
}

/// The guard as a pure decision so it is testable without a pty.
fn get_refusal(stdout_is_tty: bool, force: bool) -> Option<&'static str> {
    if stdout_is_tty && !force {
        Some("stdout is a terminal; use `keyjar show` or --force")
    } else {
        None
    }
}

fn show(store: &Store, name: &Name, quiet: bool) -> anyhow::Result<ExitCode> {
    let value = read_entry(store, name, quiet)?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&value)?;
    if needs_final_newline(&value) {
        stdout.write_all(b"\n")?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Multiline values usually end with their own newline; adding another
/// would print a blank line.
fn needs_final_newline(value: &[u8]) -> bool {
    value.last() != Some(&b'\n')
}

fn ls(store: &Store, prefix: Option<&Name>) -> anyhow::Result<ExitCode> {
    let mut stdout = std::io::stdout().lock();
    for name in store.list(prefix)? {
        writeln!(stdout, "{name}")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn rm(store: &Store, name: &Name, force: bool, quiet: bool) -> anyhow::Result<ExitCode> {
    // Check first so the prompt never names an entry that is not there. The
    // store can change while the user reads it, hence the second check below.
    if !store.contains(name)? {
        bail!("no entry named {name}");
    }
    if !force {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to remove {name} without --force when stdin is not a terminal");
        }
        if !tty::confirm(&format!("keyjar: remove {name}? [y/N] "))? {
            // Declining is not an error.
            return Ok(ExitCode::SUCCESS);
        }
    }
    if !store.remove(name)? {
        bail!("no entry named {name}");
    }
    notice(quiet, format_args!("removed {name}"));
    Ok(ExitCode::SUCCESS)
}

/// Ciphertext moves unchanged (one recipient per store), so no identity is
/// loaded anywhere on this path.
fn mv(store: &Store, old: &Name, new: &Name, force: bool, quiet: bool) -> anyhow::Result<ExitCode> {
    if old == new {
        bail!("source and destination are the same");
    }
    // Check first so the prompt never names an entry that is not there. The
    // store can change while the user reads it, hence the recheck in rename.
    if !store.contains(old)? {
        bail!("no entry named {old}");
    }
    let mut overwrite = force;
    if !force && store.contains(new)? {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to overwrite {new} without --force when stdin is not a terminal");
        }
        if !tty::confirm(&format!("keyjar: overwrite {new}? [y/N] "))? {
            // Declining is not an error.
            return Ok(ExitCode::SUCCESS);
        }
        overwrite = true;
    }
    if !store.rename(old, new, overwrite)? {
        bail!("no entry named {old}");
    }
    notice(quiet, format_args!("renamed {old} to {new}"));
    Ok(ExitCode::SUCCESS)
}

fn edit(store: &Store, name: &Name, quiet: bool) -> anyhow::Result<ExitCode> {
    let editor = std::env::var("EDITOR")
        .ok()
        .filter(|e| !e.trim().is_empty())
        .context("EDITOR is not set")?;
    let identity = identity(store, quiet)?;
    // A missing entry starts empty and is created on save; the editor is
    // the only ergonomic way to enter a multiline secret by hand.
    let initial = match store.read(name, &identity.recipient())? {
        Some(ciphertext) => {
            crypt::decrypt(&identity, &ciphertext).with_context(|| format!("entry {name}"))?
        }
        None => Vec::new(),
    };
    match edit::edit_with_editor(&editor, &initial)? {
        EditOutcome::Unchanged => notice(quiet, format_args!("{name} unchanged")),
        EditOutcome::Changed(draft) => {
            if let Err(err) = store_edit(store, name, &draft.value) {
                // An error, so --quiet does not hide it.
                eprintln!(
                    "keyjar: {name} not saved; your edit is kept unencrypted at {}",
                    draft.keep().display()
                );
                return Err(err);
            }
            notice(quiet, format_args!("stored {name}"));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Loads the identity again: a rekey may have replaced it while the editor
/// was open.
fn store_edit(store: &Store, name: &Name, value: &[u8]) -> anyhow::Result<()> {
    let identity = crypt::load_identity(&paths::identity_path()?)?;
    store.write(
        name,
        &identity.recipient(),
        &crypt::encrypt(&identity, value)?,
    )
}

fn env(store: &Store, namespace: Option<&Namespace>, quiet: bool) -> anyhow::Result<ExitCode> {
    // Printed only once complete: eval would apply the lines before an error.
    let mut exports = String::new();
    for (var, _, value) in decrypted_pairs(store, namespace, quiet)? {
        let value = String::from_utf8(value)
            .map_err(|e| anyhow::anyhow!("value for {var} is not valid UTF-8: {e}"))?;
        exports += &format!("export {var}={}\n", name::shell_quote(&value));
    }
    std::io::stdout().write_all(exports.as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

/// Secrets reach the child through its environment and nowhere else. exec
/// replaces this process, so there is no keyjar left holding plaintext and no
/// wrapper to translate the child's exit status or signal. Returning at all
/// means exec failed.
fn run_cmd(
    store: &Store,
    namespace: Option<&Namespace>,
    cmd: &[String],
    quiet: bool,
) -> anyhow::Result<ExitCode> {
    let pairs = decrypted_pairs(store, namespace, quiet)?;
    let mut command = std::process::Command::new(&cmd[0]);
    command.args(&cmd[1..]).envs(
        pairs
            .into_iter()
            .map(|(var, _, value)| (var, std::ffi::OsString::from_vec(value))),
    );
    Err(command.exec()).with_context(|| format!("running {}", cmd[0]))
}

/// (VAR, name, value) triples for env and run. Errors instead of skipping:
/// a NUL byte cannot cross the environment.
fn decrypted_pairs(
    store: &Store,
    namespace: Option<&Namespace>,
    quiet: bool,
) -> anyhow::Result<Vec<(String, Name, Vec<u8>)>> {
    // Nothing selected means nothing to decrypt, so do not demand an identity.
    // `keyjar run -- cmd` stays usable before the first secret exists. A
    // prefix asks for secrets, so there an empty selection is a mistake.
    if store.list_namespace(namespace)?.is_empty() {
        if let Some(namespace) = namespace {
            bail!("no entries under {namespace}/");
        }
        return Ok(Vec::new());
    }
    let identity = existing_identity(store, quiet)?;
    let entries = store.snapshot(namespace, &identity.recipient())?;
    let names: Vec<_> = entries.iter().map(|(name, _)| name.clone()).collect();
    let pairs = name::env_pairs(&names, namespace)?;
    let mut entries: std::collections::BTreeMap<_, _> = entries.into_iter().collect();
    pairs
        .into_iter()
        .map(|(var, name)| {
            let ciphertext = entries
                .remove(&name)
                .expect("environment pairs came from the store snapshot");
            let value =
                crypt::decrypt(&identity, &ciphertext).with_context(|| format!("entry {name}"))?;
            if value.contains(&0) {
                bail!("value for {name} contains a NUL byte");
            }
            Ok((var, name, value))
        })
        .collect()
}

/// Two cases, told apart by the store's marker. A store on `identity`
/// rotates. A store on identity.old (left behind when another store rotated,
/// or by a rotation cut short) moves onto `identity`.
///
/// A rotation re-encrypts every entry in memory first, so a bad entry stops
/// it before anything changes. The checkpoint then copies the current key to
/// identity.old and installs the new one, and only after that are entries and
/// the marker written. Every step is durable before the next, `identity`
/// always exists, and a crash at any point leaves a state that rerunning
/// rekey finishes.
fn rekey(store: &Store, force: bool, quiet: bool) -> anyhow::Result<ExitCode> {
    let identity_path = paths::identity_path()?;
    let old_path = paths::identity_sibling(&identity_path, ".old");
    let new_path = paths::identity_sibling(&identity_path, ".new");
    if new_path.exists() {
        bail!("{}", interrupted_rekey_message(&identity_path, &new_path));
    }
    // Fail on a missing identity before the lock file can create anything.
    crypt::load_identity(&identity_path)?;
    let _lock = lock_identity(&identity_path)?;
    // Under the lock no other write to the key files can be in flight.
    files::remove_stale_temps(&identity_path)
        .with_context(|| format!("cleaning up beside {}", identity_path.display()))?;
    // Another rekey may have swapped the keys before the lock was taken.
    let old_identity = crypt::load_identity(&identity_path)?;
    let Some(marker) = store.bound_recipient()? else {
        // Errors first if entries exist without a marker.
        store.list(None)?;
        bail!(
            "no keyjar store at {} (missing or empty); nothing to rekey",
            store.dir().display()
        );
    };
    if marker != old_identity.recipient() {
        let Some(from) = left_behind(store, &old_identity, &old_path)? else {
            if !old_path.exists() {
                return Err(store.wrong_identity().into());
            }
            bail!(
                "this store uses neither {} nor {}",
                identity_path.display(),
                old_path.display()
            );
        };
        return move_store(
            store,
            (&from, &old_path),
            (&old_identity, &identity_path),
            force,
            quiet,
        );
    }
    if identity_path.symlink_metadata()?.is_symlink() {
        bail!(
            "{} is a symlink, which rekey would replace with a file; rotate it by hand",
            identity_path.display()
        );
    }
    if crypt::holds_several_keys(&identity_path)? {
        bail!(
            "{} holds more than one key and rekey would drop the others; \
             give keyjar a file of its own",
            identity_path.display()
        );
    }
    // Refuse before the prompt; the checkpoint checks again, since identity.old
    // can change while the prompt waits.
    if old_path.exists() {
        check_entries(store, &old_identity, &old_path)?;
        check_old_key(&old_identity, &old_path)?;
    }
    // Rekeying from an older kind is the migration to the current one. Say so.
    let migration = (!old_identity.is_current())
        .then(|| format!(" from {} to {}", old_identity.kind(), crypt::CURRENT));
    let migration = migration.as_deref().unwrap_or("");
    if !force {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to rekey without --force when stdin is not a terminal");
        }
        if !tty::confirm(&format!(
            "keyjar: re-encrypt the store{migration} and replace the identity? [y/N] "
        ))? {
            // Declining is not an error.
            return Ok(ExitCode::SUCCESS);
        }
    }
    let original = std::fs::read(&identity_path)
        .with_context(|| format!("reading identity {}", identity_path.display()))?;
    let new_identity = crypt::Identity::generate();
    let count = store.rekey(
        &old_identity.recipient(),
        &new_identity.recipient(),
        |_, ciphertext| {
            let plaintext = crypt::decrypt(&old_identity, ciphertext)?;
            crypt::encrypt(&new_identity, &plaintext)
        },
        || {
            match files::write_private(&old_path, &original, false) {
                Ok(()) => {}
                // A copy from a rotation cut short after this step.
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    check_old_key(&old_identity, &old_path)?;
                }
                Err(err) => {
                    return Err(err).with_context(|| format!("writing {}", old_path.display()));
                }
            }
            crypt::write_identity_file(&identity_path, &new_identity, true)
                .with_context(|| format!("installing {}", identity_path.display()))
        },
    )?;
    let entries = if count == 1 { "entry" } else { "entries" };
    notice(quiet, format_args!("rekeyed {count} {entries}{migration}"));
    notice(
        quiet,
        format_args!(
            "previous key kept at {}; run `keyjar --store DIR rekey` in any other \
             store, then delete it",
            old_path.display()
        ),
    );
    Ok(ExitCode::SUCCESS)
}

/// check_old_key advises deleting identity.old. An entry restored from an
/// older copy of the store may still need it.
fn check_entries(
    store: &Store,
    current: &crypt::Identity,
    old_path: &std::path::Path,
) -> anyhow::Result<()> {
    for (name, ciphertext) in store.snapshot(None, &current.recipient())? {
        crypt::decrypt(current, &ciphertext).with_context(|| {
            format!(
                "entry {name} does not open with the current identity. Keep {}, \
                 try it with `age -d -i`, and set the entry again",
                old_path.display()
            )
        })?;
    }
    Ok(())
}

/// identity.old may hold the current key: a rotation cut short after copying
/// it. Anything else may be another store's only key, so refuse to rotate
/// over it.
fn check_old_key(current: &crypt::Identity, old_path: &std::path::Path) -> anyhow::Result<()> {
    let refusal = || {
        format!(
            "{} is from the last rekey. If no other store uses it, delete it and \
             rerun; otherwise run `keyjar --store DIR rekey` in each store first",
            old_path.display()
        )
    };
    let old = crypt::load_identity(old_path).with_context(refusal)?;
    if old.recipient() != current.recipient() {
        bail!("{}", refusal());
    }
    Ok(())
}

/// Held for a whole rekey, prompt included, so two stores cannot rotate the
/// shared identity at once. try_lock, because the holder may be waiting on a
/// person. Never deleted: unlinking would let the next rekey lock a fresh
/// inode past a live holder.
fn lock_identity(identity: &std::path::Path) -> anyhow::Result<std::fs::File> {
    let path = paths::identity_sibling(identity, ".lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => bail!("another keyjar rekey is running"),
        // TryLockError's message drops the io cause; keep it.
        Err(std::fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// The identity at `old_path`, if this store is still bound to it. A store
/// off the current identity may depend on that file, so failing to read it
/// is an error, never a silent "no": the next advice would be to delete it.
fn left_behind(
    store: &Store,
    current: &crypt::Identity,
    old_path: &std::path::Path,
) -> anyhow::Result<Option<crypt::Identity>> {
    let Some(marker) = store.bound_recipient()? else {
        return Ok(None);
    };
    if marker == current.recipient() || !old_path.exists() {
        return Ok(None);
    }
    let old =
        crypt::load_identity(old_path).context("this store is not on the current identity")?;
    Ok(Some(old).filter(|old| old.recipient() == marker))
}

/// Re-encrypt a store from `from` to `to` without touching either key file,
/// so both keys stay on disk at every crash point. The marker is written
/// last, so a crash leaves it on `from` and a rerun lands here again. Entries
/// a crashed run already moved decrypt with `to` and are kept as they are.
fn move_store(
    store: &Store,
    (from, from_path): (&crypt::Identity, &std::path::Path),
    (to, to_path): (&crypt::Identity, &std::path::Path),
    force: bool,
    quiet: bool,
) -> anyhow::Result<ExitCode> {
    let (from_name, to_name) = (from_path.display(), to_path.display());
    if !force {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to rekey without --force when stdin is not a terminal");
        }
        if !tty::confirm(&format!(
            "keyjar: re-encrypt the store from {from_name} to {to_name}? [y/N] "
        ))? {
            // Declining is not an error.
            return Ok(ExitCode::SUCCESS);
        }
    }
    let count = store.rekey(
        &from.recipient(),
        &to.recipient(),
        |_, ciphertext| match crypt::decrypt(from, ciphertext) {
            Ok(plaintext) => crypt::encrypt(to, &plaintext),
            Err(err) => match crypt::decrypt(to, ciphertext) {
                Ok(_) => Ok(ciphertext.to_vec()),
                Err(_) => Err(err),
            },
        },
        // `to` may have been installed by a rekey killed before its directory
        // sync. Entries must not reach disk ahead of their key.
        || files::sync_parent(to_path).with_context(|| format!("syncing {to_name}")),
    )?;
    let entries = if count == 1 { "entry" } else { "entries" };
    notice(
        quiet,
        format_args!("moved {count} {entries} from {from_name} to {to_name}"),
    );
    notice(
        quiet,
        format_args!("delete {from_name} once no other store needs it"),
    );
    Ok(ExitCode::SUCCESS)
}

/// keyjar 0.1.0 rotated through identity.new, and a crash could leave it
/// behind. Any store may have entries on either key by then, so the advice
/// keeps both: after the swap, rekey moves whatever is left.
fn interrupted_rekey_message(identity: &std::path::Path, new_path: &std::path::Path) -> String {
    let (id, new) = (identity.display(), new_path.display());
    // The swap renamed identity away before installing identity.new.
    if !identity.exists() {
        return format!("an interrupted rekey left {new} and no {id}; finish it: mv {new} {id}");
    }
    if crypt::load_identity(new_path).is_err() {
        return format!(
            "an interrupted rekey left {new}, which holds no usable key; \
             delete it once every entry in every store reads"
        );
    }
    let old = paths::identity_sibling(identity, ".old");
    if old.exists() {
        return format!(
            "an interrupted rekey left {new}. {} may be another store's only key; \
             move it somewhere safe and rerun",
            old.display()
        );
    }
    format!(
        "an interrupted rekey left {new}; finish it: mv {id} {id}.old && mv {new} {id}, \
         then run `keyjar --store DIR rekey` in each store keyjar cannot read"
    )
}

fn read_entry(store: &Store, name: &Name, quiet: bool) -> anyhow::Result<Vec<u8>> {
    let identity = existing_identity(store, quiet)?;
    let Some(ciphertext) = store.read(name, &identity.recipient())? else {
        bail!("no entry named {name}");
    };
    crypt::decrypt(&identity, &ciphertext).with_context(|| format!("entry {name}"))
}

/// For set and edit, which may be the first use ever.
fn identity(store: &Store, quiet: bool) -> anyhow::Result<crypt::Identity> {
    let path = paths::identity_path()?;
    // A new key could never open a store that already has one. The marker is
    // read first: a concurrent first use creates the identity before it.
    if store.bound_recipient()?.is_some() && !path.try_exists()? {
        crypt::refuse_beside_leftover_keys(&path)?;
        bail!(
            "no identity at {}; {} names the key this store needs",
            path.display(),
            store.marker_path().display()
        );
    }
    let (identity, source) = crypt::load_or_create_identity(&path)?;
    if matches!(source, IdentitySource::Created) {
        notice(
            quiet,
            format_args!("created identity at {}", path.display()),
        );
    }
    suggest_rekey(store, &identity, quiet);
    Ok(identity)
}

/// For reads. Entries exist, so the identity must too.
fn existing_identity(store: &Store, quiet: bool) -> anyhow::Result<crypt::Identity> {
    let identity = crypt::load_identity(&paths::identity_path()?)?;
    suggest_rekey(store, &identity, quiet);
    Ok(identity)
}

/// Scripts that only ever read would otherwise never learn their key kind is
/// on its way out. rekey loads its identity directly, so it never nags.
fn suggest_rekey(store: &Store, identity: &crypt::Identity, quiet: bool) {
    if !identity.is_current() {
        notice(
            quiet,
            format_args!(
                "identity is {}, which a later keyjar drops; run `{}`",
                identity.kind(),
                rekey_command(store)
            ),
        );
    }
}

/// Names the store, since plain `keyjar rekey` acts on the default one.
fn rekey_command(store: &Store) -> String {
    let dir = store.dir().display().to_string();
    format!("keyjar --store {} rekey", name::shell_quote(&dir))
}

fn notice(quiet: bool, message: std::fmt::Arguments) {
    if !quiet {
        eprintln!("keyjar: {message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Integration tests never have a tty, so the guard decision is only
    // testable here as a pure function.
    #[test]
    fn get_refuses_a_tty_without_force() {
        assert!(get_refusal(true, false).is_some());
        assert!(get_refusal(true, true).is_none());
        assert!(get_refusal(false, false).is_none());
        assert!(get_refusal(false, true).is_none());
    }

    #[test]
    fn show_adds_a_newline_only_when_missing() {
        assert!(needs_final_newline(b"value"));
        assert!(!needs_final_newline(b"line\n"));
        assert!(needs_final_newline(b""));
    }
}
