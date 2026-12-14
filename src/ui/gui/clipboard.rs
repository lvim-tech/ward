//! Pasting a passphrase from the clipboard.
//!
//! Through `wl-paste` (Wayland) or `xclip` (X11), not through a clipboard crate. Every
//! crate that speaks the Wayland data-device protocol hands the selection back as a
//! `String` it allocated — a heap copy of the passphrase that nothing wipes, which is the one
//! thing this program exists not to make. A child process writes into a pipe instead, and
//! the pipe is read through a small stack buffer, wiped after every chunk, straight into the
//! locked buffer.
//!
//! What that does not change, said plainly: the clipboard itself is not ward's to protect.
//! Whatever put the passphrase there — and any clipboard manager keeping a history — still
//! holds it after the paste.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::secret::{wipe_bytes, Secret};

/// How long the program owning the selection gets to hand it over. It is a peer process and
/// it can hang; without a limit, so would the prompt — with the window frozen and no way to
/// cancel it, since the event loop is the thing that would be waiting.
const WAIT: Duration = Duration::from_secs(2);

/// Why a paste put nothing in the field. Each says something the user can act on, which is
/// why "it did not work" is not one of them.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The clipboard is empty or holds no text (an image, a file).
    NoText,
    /// Longer than the room left in the field. Pasting the part that fits would be pasting
    /// a different passphrase, so none of it goes in.
    TooLong,
    /// More than one line, or a control character. A passphrase is one line; a clipboard
    /// holding a paragraph is a copy of the wrong thing.
    NotOneLine,
    /// Not UTF-8. The count under the field would then describe bytes, not characters.
    NotText,
    /// The helper could not be run, or did not answer in time.
    Failed(String),
}

impl Refused {
    /// The line shown under the field.
    pub fn message(&self) -> String {
        match self {
            Refused::NoText => "nothing pasted: the clipboard holds no text".into(),
            Refused::TooLong => "nothing pasted: too long for the field".into(),
            Refused::NotOneLine => "nothing pasted: the clipboard holds more than one line".into(),
            Refused::NotText => "nothing pasted: the clipboard is not valid text".into(),
            Refused::Failed(why) => format!("nothing pasted: {why}"),
        }
    }
}

/// Appends the clipboard's text to `buf`, or leaves `buf` exactly as it was.
pub fn paste_into(buf: &mut Secret) -> Result<(), Refused> {
    let (prog, args) = helper()?;
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Refused::Failed(format!("{prog} could not be run: {e}")))?;

    let start = buf.len();
    if let Err(e) = read_into(&mut child, buf) {
        // A timeout or an overflow leaves the helper still writing. It is killed rather than
        // waited on, or a hung owner of the selection would hang ward too.
        let _ = child.kill();
        let _ = child.wait();
        buf.truncate(start);
        return Err(e);
    }
    let _ = child.wait();
    if buf.len() == start {
        // wl-paste and xclip both exit non-zero with nothing on stdout when the selection is
        // empty or offers no text type — its exit status adds nothing to "no text".
        return Err(Refused::NoText);
    }
    settle(buf, start)
}

/// The helper for the session the window is on. `gui_frontend` has already put the CLIENT's
/// display variables into this process's environment, so the child inherits the same
/// display the window opened on.
fn helper() -> Result<(&'static str, &'static [&'static str]), Refused> {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("WAYLAND_DISPLAY") {
        // `--no-newline` stops wl-paste adding one; one already in the selection is
        // `settle`'s to deal with.
        Ok(("wl-paste", &["--no-newline", "--type", "text"]))
    } else if set("DISPLAY") {
        Ok(("xclip", &["-out", "-selection", "clipboard"]))
    } else {
        Err(Refused::Failed(
            "no display to read a clipboard from".into(),
        ))
    }
}

/// Reads the helper's stdout into `buf` through a wiped stack chunk, bounded by `WAIT` and
/// by the room left in `buf`.
fn read_into(child: &mut Child, buf: &mut Secret) -> Result<(), Refused> {
    let Some(out) = child.stdout.as_mut() else {
        return Err(Refused::Failed("no pipe from the clipboard helper".into()));
    };
    let fd = out.as_raw_fd();
    let deadline = Instant::now() + WAIT;
    let mut chunk = [0u8; 256];
    let result = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break Err(Refused::Failed("the clipboard did not answer".into()));
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, owned by this frame.
        let r = unsafe { libc::poll(&mut pfd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break Err(Refused::Failed(format!("waiting for the clipboard: {e}")));
        }
        if r == 0 {
            continue; // the deadline check at the top ends it
        }
        match out.read(&mut chunk) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if buf.len() + n > buf.capacity() {
                    break Err(Refused::TooLong);
                }
                buf.push(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Err(Refused::Failed(format!("reading the clipboard: {e}"))),
        }
    };
    wipe_bytes(&mut chunk);
    result
}

/// Judges what was just appended after `start`, and takes it back if it is not one line of
/// text. One trailing line break is dropped rather than refused: copying a line from a
/// terminal or an editor usually brings its newline along, and that is not part of anyone's
/// passphrase.
fn settle(buf: &mut Secret, start: usize) -> Result<(), Refused> {
    let mut end = buf.len();
    let added = &buf.as_bytes()[start..end];
    if added.ends_with(b"\r\n") {
        end -= 2;
    } else if added.ends_with(b"\n") {
        end -= 1;
    }
    buf.truncate(end);

    // Borrowed, not converted: `from_utf8` validates in place and allocates nothing.
    let verdict = match std::str::from_utf8(&buf.as_bytes()[start..]) {
        Err(_) => Err(Refused::NotText),
        Ok("") => Err(Refused::NoText),
        Ok(s) if s.chars().any(char::is_control) => Err(Refused::NotOneLine),
        Ok(_) => Ok(()),
    };
    if verdict.is_err() {
        buf.truncate(start);
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(before: &str, pasted: &[u8]) -> (Secret, usize) {
        let mut s = Secret::with_capacity(64).unwrap();
        s.push(before.as_bytes());
        let start = s.len();
        s.push(pasted);
        (s, start)
    }

    #[test]
    fn a_trailing_newline_is_dropped() {
        let (mut s, start) = with("ab", "парола\n".as_bytes());
        assert_eq!(settle(&mut s, start), Ok(()));
        assert_eq!(s.as_bytes(), "abпарола".as_bytes());
        let (mut s, start) = with("", b"x\r\n");
        assert_eq!(settle(&mut s, start), Ok(()));
        assert_eq!(s.as_bytes(), b"x");
    }

    #[test]
    fn a_second_line_takes_the_whole_paste_back() {
        let (mut s, start) = with("ab", b"one\ntwo");
        assert_eq!(settle(&mut s, start), Err(Refused::NotOneLine));
        assert_eq!(s.as_bytes(), b"ab", "what was typed before must survive");
    }

    #[test]
    fn control_characters_are_refused() {
        let (mut s, start) = with("", b"pass\tword");
        assert_eq!(settle(&mut s, start), Err(Refused::NotOneLine));
        assert!(s.is_empty());
    }

    #[test]
    fn bytes_that_are_not_utf8_are_refused() {
        // Half of a Cyrillic letter: counted as a character, it would make the count lie.
        let (mut s, start) = with("a", &[0xD0]);
        assert_eq!(settle(&mut s, start), Err(Refused::NotText));
        assert_eq!(s.as_bytes(), b"a");
    }

    #[test]
    fn a_lone_newline_is_no_text() {
        let (mut s, start) = with("a", b"\n");
        assert_eq!(settle(&mut s, start), Err(Refused::NoText));
        assert_eq!(s.as_bytes(), b"a");
    }
}
