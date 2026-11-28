//! Explicit consent for commands that deliberately remove access, wherever they are run.

use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{Context, Result, ensure};

/// Explain what a command takes away, and return only once that is accepted: by its
/// `--force`, or by an answer typed at a terminal. Call it before changing anything.
pub(crate) fn require(consequence: &str, force: bool) -> Result<()> {
    // An answer counts only from someone who can have read the question.
    let terminal = io::stdin().is_terminal() && io::stderr().is_terminal();
    confirm(
        consequence,
        force,
        terminal,
        &mut io::stdin().lock(),
        &mut io::stderr().lock(),
    )
}

/// Input is read only to answer the question.
fn confirm(
    consequence: &str,
    force: bool,
    terminal: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    // Nothing in a name or path may restyle the terminal or overwrite the explanation.
    writeln!(output, "{}", crate::visible(consequence)).context("explain the change")?;
    output.flush().context("explain the change")?;
    if force {
        return Ok(());
    }
    ensure!(
        terminal,
        "Nothing was changed: there is no terminal to confirm on. To accept this, run the \
         command again with --force"
    );
    write!(output, "Proceed? [y/N] ").context("ask for confirmation")?;
    output.flush().context("ask for confirmation")?;
    let mut answer = String::new();
    input.read_line(&mut answer).context("read the answer")?;
    let answer = answer.trim();
    ensure!(
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
        "cancelled. Nothing was changed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the change would be made, and how much of the input was left unread.
    fn answered(force: bool, terminal: bool, input: &str) -> (bool, usize) {
        let mut unread = input.as_bytes();
        let result = confirm("consequence", force, terminal, &mut unread, &mut Vec::new());
        (result.is_ok(), unread.len())
    }

    #[test]
    fn access_is_removed_only_with_explicit_consent() {
        for accepted in ["y\n", "Y\r\n", " yes \n", "YES"] {
            assert!(answered(false, true, accepted).0, "{accepted:?}");
        }
        for declined in ["", "\n", "n\n", "no\n", "yess\n", "ok\n", "\ny\n"] {
            assert!(!answered(false, true, declined).0, "{declined:?}");
        }
        // Without a terminal nothing piped in counts as an answer, or is consumed.
        assert_eq!(answered(false, false, "y\n"), (false, 2));
        // --force needs no terminal and leaves the input alone.
        assert_eq!(answered(true, false, "n\n"), (true, 2));
        assert_eq!(answered(true, true, "n\n"), (true, 2));
        // One line answers; what was typed after it stays.
        assert_eq!(answered(false, true, "y\nnext\n"), (true, 5));
    }
}
