//! The clap surface. Doc comments here are the --help text, so they speak to
//! the user. Maintainer notes belong in app.
//!
//! clap does not wrap text here, so long help is verbatim and broken by hand at
//! 80 columns. Verbatim keeps a final period, so its first line has none, to
//! match the other commands in -h.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::name::{Name, Namespace};

/// A minimal CLI stash for API keys and small secrets
///
/// A store belongs to the identity that first wrote to it. To move or back up a
/// store, copy the whole directory. To keep it elsewhere, link the whole directory,
/// not parts of it. Do not put one store inside another.
///
/// The identity is a standard post-quantum age identity (AGE-SECRET-KEY-PQ-1...).
/// An age or rage release that supports those can open an entry file:
/// age -d -i ~/.config/keyjar/identity FILE.age
#[derive(Debug, Parser)]
#[command(name = "keyjar", version, verbatim_doc_comment)]
pub struct Cli {
    /// Store directory (default: $KEYJAR_STORE, then $XDG_DATA_HOME/keyjar).
    #[arg(long, global = true, value_name = "PATH")]
    pub store: Option<PathBuf>,

    /// Suppress status messages on stderr.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Store a value read from stdin, without echo on a terminal. Overwrites.
    Set {
        name: Name,
        /// Keep every line. Without it, a second line is an error.
        #[arg(short, long)]
        multiline: bool,
    },
    /// Print a value to stdout with no trailing newline. Refuses a terminal.
    Get {
        name: Name,
        /// Print even when stdout is a terminal.
        #[arg(short, long)]
        force: bool,
        /// Append a trailing newline.
        #[arg(short, long)]
        newline: bool,
    },
    /// Print a value for terminal viewing, with a trailing newline.
    Show { name: Name },
    /// List entry names, never values.
    Ls { prefix: Option<Name> },
    /// Delete an entry. Asks on a terminal unless --force.
    Rm {
        name: Name,
        /// Delete without confirming.
        #[arg(short, long)]
        force: bool,
    },
    /// Rename an entry. Asks before overwriting an existing destination.
    Mv {
        old: Name,
        new: Name,
        /// Overwrite an existing destination without confirming.
        #[arg(short, long)]
        force: bool,
    },
    /// Edit a value in $EDITOR. Creates the entry if it does not exist
    ///
    /// The editor gets a decrypted temporary file in $XDG_RUNTIME_DIR, or in the system
    /// temp directory if that cannot be used. keyjar deletes the file afterwards. It
    /// stays behind if the edit cannot be saved, or if the terminal is closed while the
    /// editor is open.
    ///
    /// The editor may keep copies of its own, such as a swap or history file. Turn
    /// those off in EDITOR if that matters to you.
    #[command(verbatim_doc_comment)]
    Edit { name: Name },
    /// Print export lines for eval
    ///
    /// Each name becomes a variable in uppercase, with _ for anything that is not a
    /// letter or digit. A prefix is stripped first. work/aws-access-key becomes
    /// AWS_ACCESS_KEY with the prefix work, and WORK_AWS_ACCESS_KEY without one. A
    /// prefix that matches no entry is an error.
    ///
    /// Shells reserve some names and may ignore an eval that sets them, such as
    /// USERNAME in zsh. keyjar run does not have this problem.
    #[command(verbatim_doc_comment)]
    Env {
        /// Select strict descendants of this namespace.
        prefix: Option<Namespace>,
    },
    /// Run a command with secrets added to its environment only
    ///
    /// Each name becomes a variable in uppercase, with _ for anything that is not a
    /// letter or digit. A prefix is stripped first. work/aws-access-key becomes
    /// AWS_ACCESS_KEY with the prefix work, and WORK_AWS_ACCESS_KEY without one. A
    /// prefix that matches no entry is an error.
    ///
    /// keyjar replaces itself with the command, so the exit code and signals are the
    /// command's own. Names that shells reserve, such as USERNAME in zsh, are set too.
    #[command(verbatim_doc_comment)]
    Run {
        /// Select strict descendants of this namespace.
        prefix: Option<Namespace>,
        /// The command, after --.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Re-encrypt every entry to a freshly generated identity
    ///
    /// The new identity is of the kind keyjar currently creates. The previous one is
    /// kept as identity.old. Stores share the identity, so any other store still needs
    /// identity.old. Run keyjar --store DIR rekey in each of them before you delete it.
    ///
    /// Copies of a store made before the rekey still need the old key. Back it up first
    /// if you have any.
    ///
    /// An interrupted rekey finishes when run again. Only one rekey runs at a time.
    #[command(verbatim_doc_comment)]
    Rekey {
        /// Rekey without confirming.
        #[arg(short, long)]
        force: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    // The optional prefix before -- is the one parse that could go wrong.
    // last = true must keep the command words out of the prefix slot.
    #[test]
    fn run_with_a_prefix_and_separator_fills_both() {
        let cli = parse(&["keyjar", "run", "work", "--", "env", "-i"]).unwrap();
        let Command::Run { prefix, cmd } = cli.command else {
            panic!("not run");
        };
        assert_eq!(prefix.unwrap().to_string(), "work");
        assert_eq!(cmd, ["env", "-i"]);
    }

    #[test]
    fn run_without_a_prefix_leaves_it_empty() {
        let cli = parse(&["keyjar", "run", "--", "env"]).unwrap();
        let Command::Run { prefix, cmd } = cli.command else {
            panic!("not run");
        };
        assert_eq!(prefix, None);
        assert_eq!(cmd, ["env"]);
    }

    // Guessing which token starts the command would run the wrong program.
    #[test]
    fn run_without_the_separator_is_rejected() {
        assert!(parse(&["keyjar", "run", "work", "env"]).is_err());
    }

    #[test]
    fn run_with_an_empty_command_is_rejected() {
        assert!(parse(&["keyjar", "run", "--"]).is_err());
        assert!(parse(&["keyjar", "run", "work", "--"]).is_err());
    }

    #[test]
    fn global_flags_parse_after_the_subcommand() {
        let cli = parse(&["keyjar", "get", "openai", "--store", "/s", "-q"]).unwrap();
        assert_eq!(cli.store.as_deref(), Some(std::path::Path::new("/s")));
        assert!(cli.quiet);
    }

    #[test]
    fn every_subcommand_parses() {
        for args in [
            vec!["keyjar", "set", "openai"],
            vec!["keyjar", "set", "openai", "-m"],
            vec!["keyjar", "get", "openai", "-f", "-n"],
            vec!["keyjar", "show", "openai"],
            vec!["keyjar", "ls"],
            vec!["keyjar", "ls", "work"],
            vec!["keyjar", "rm", "openai", "-f"],
            vec!["keyjar", "mv", "openai", "work/openai"],
            vec!["keyjar", "mv", "openai", "work/openai", "-f"],
            vec!["keyjar", "edit", "openai"],
            vec!["keyjar", "env"],
            vec!["keyjar", "env", "work"],
            vec!["keyjar", "rekey"],
            vec!["keyjar", "rekey", "-f"],
        ] {
            parse(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
    }
}
