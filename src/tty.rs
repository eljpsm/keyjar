//! Terminal input: the no-echo secret read and the y/N confirmation.
//! Prompts go to stderr so stdout stays clean for values. The termios guard
//! restores the terminal from Drop, so a panic or early return cannot leave
//! the shell echo-less.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;

use anyhow::{Context, bail};

/// Linux cuts a longer terminal line to this many bytes without a word.
const TERMINAL_LINE_MAX: usize = 4095;

/// Read a secret from stdin. On a terminal the input is not echoed; from a
/// pipe it is read plainly. Single-line mode strips the trailing newline,
/// multiline reads to EOF verbatim. Input that is empty or would be stored
/// only in part is an error, since `set` overwrites.
pub(crate) fn read_secret(name: &str, multiline: bool, quiet: bool) -> anyhow::Result<Vec<u8>> {
    let stdin = std::io::stdin();
    let (value, more) = if stdin.is_terminal() {
        read_hidden(&stdin, name, multiline, quiet)?
    } else {
        let mut input = stdin.lock();
        let value = read_plain(&mut input, multiline)?;
        // Blank lines are dropped. They are no part of a one-line secret.
        let more = input
            .bytes()
            .any(|byte| !byte.is_ok_and(|byte| byte.is_ascii_whitespace()));
        (value, more)
    };
    if more {
        bail!("more than one line; {name} not changed. Use --multiline to store them all");
    }
    if value.is_empty() {
        bail!("empty value; {name} not changed");
    }
    Ok(value)
}

/// The value, and whether more lines followed it.
fn read_hidden(
    stdin: &std::io::Stdin,
    name: &str,
    multiline: bool,
    quiet: bool,
) -> anyhow::Result<(Vec<u8>, bool)> {
    let guard = NoEcho::engage(stdin.as_raw_fd()).context("disabling echo")?;
    if !quiet {
        let hint = if multiline { " (end with ^D)" } else { "" };
        eprint!("value for {name}{hint}: ");
        std::io::stderr().flush()?;
    }
    let value = read_plain(&mut stdin.lock(), multiline);
    let more = !multiline && guard.discard_rest(&mut stdin.lock());
    drop(guard);
    // The terminal swallowed the enter keypress along with the input.
    eprintln!();
    let value = value?;
    if value
        .split(|&byte| byte == b'\n')
        .any(|line| line.len() >= TERMINAL_LINE_MAX)
    {
        bail!("line too long for a terminal; {name} not changed. Pipe the value in instead");
    }
    Ok((value, more))
}

fn read_plain(input: &mut impl BufRead, multiline: bool) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if multiline {
        input.read_to_end(&mut buf).context("reading stdin")?;
        Ok(buf)
    } else {
        input.read_until(b'\n', &mut buf).context("reading stdin")?;
        Ok(strip_one_line(buf))
    }
}

/// Drop a trailing `\n` or `\r\n`. The newline ends the entry; it is not
/// part of the secret.
fn strip_one_line(mut line: Vec<u8>) -> Vec<u8> {
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    line
}

/// Ask on stderr, default No. Only called when stdin is a terminal.
pub(crate) fn confirm(prompt: &str) -> anyhow::Result<bool> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("reading stdin")?;
    let answer = answer.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

struct NoEcho {
    fd: i32,
    original: libc::termios,
}

impl NoEcho {
    fn engage(fd: i32) -> std::io::Result<Self> {
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let hidden = without_echo(original);
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The shell turns echo back on when a suspended job resumes, so Ctrl-Z
        // cancels like Ctrl-C.
        unsafe { libc::signal(libc::SIGTSTP, interrupt as *const () as libc::sighandler_t) };
        Ok(NoEcho { fd, original })
    }

    /// Read and drop the rest of a paste until it pauses. Left alone, it would
    /// reach the shell and its history. True if it held more than blank lines.
    fn discard_rest(&self, input: &mut impl BufRead) -> bool {
        // Without ICANON a last line with no newline is readable too. VMIN and
        // VTIME end the input after 0.1 s of silence.
        let mut raw = without_echo(self.original);
        raw.c_lflag &= !libc::ICANON;
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 1;
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw) };
        let mut rest = Vec::new();
        let _ = input.read_to_end(&mut rest);
        !rest.trim_ascii().is_empty()
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.original) };
    }
}

extern "C" fn interrupt(_: libc::c_int) {
    unsafe { libc::raise(libc::SIGINT) };
}

/// Clear ECHO only. ICANON stays on so line editing keeps working while the
/// secret is typed.
fn without_echo(mut t: libc::termios) -> libc::termios {
    t.c_lflag &= !libc::ECHO;
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_line_read_strips_the_newline_variants() {
        assert_eq!(strip_one_line(b"secret\n".to_vec()), b"secret");
        assert_eq!(strip_one_line(b"secret\r\n".to_vec()), b"secret");
        assert_eq!(strip_one_line(b"secret".to_vec()), b"secret");
        assert_eq!(strip_one_line(b"".to_vec()), b"");
    }

    // A pipe can hold more than one line; single-line mode must take only
    // the first, multiline must take everything.
    #[test]
    fn plain_reads_honor_the_multiline_switch() {
        let input = b"first\nsecond\n";
        assert_eq!(read_plain(&mut &input[..], false).unwrap(), b"first");
        assert_eq!(read_plain(&mut &input[..], true).unwrap(), input);
    }

    #[test]
    fn the_echo_transform_clears_echo_and_nothing_else() {
        let mut t = unsafe { std::mem::zeroed::<libc::termios>() };
        t.c_lflag = libc::ECHO | libc::ICANON | libc::ISIG;
        let hidden = without_echo(t);
        assert_eq!(hidden.c_lflag & libc::ECHO, 0);
        assert_ne!(hidden.c_lflag & libc::ICANON, 0);
        assert_ne!(hidden.c_lflag & libc::ISIG, 0);
    }
}
