// SPDX-License-Identifier: Apache-2.0
//! The operator's log. Results go to stdout (a digest, a path, a verdict) so
//! they can be piped or captured; everything else goes to stderr through this
//! module, one format for all of it:
//!
//! ```text
//! [ERROR] ca sign refused: the quorum is 3
//! [WARN ] host usb-storage: loaded
//! [INFO ] phase: reading the cards
//! [INFO ] ykman -d 1 piv objects export 5fc10d -
//! ```
//!
//! `error` and `warn` say something is wrong, `info` tells the operator what
//! is happening. Every level is always printed: the screen is the ceremony
//! transcript, and what it holds must not depend on a log setting.
//! Continuation lines of a multi-line message are indented under the first.
//! Colour is used only on a terminal and never when `NO_COLOR` is set.
//!
//! Shared by both tiers and free of dependencies: the offline binary links no
//! logging stack (design 12.1). A frontend brings the macros into scope with
//! `#[macro_use] extern crate trust_ops_core;`.

use std::io::{IsTerminal, Write};

/// How loud a line is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// Something failed or was refused.
    Error,
    /// Something is off but the run goes on.
    Warn,
    /// What the run is doing.
    Info,
}

impl Level {
    /// The fixed-width tag in front of every line.
    fn tag(self) -> &'static str {
        match self {
            Level::Error => "[ERROR]",
            Level::Warn => "[WARN ]",
            Level::Info => "[INFO ]",
        }
    }

    /// The ANSI colour of the tag.
    fn colour(self) -> &'static str {
        match self {
            Level::Error => "31",
            Level::Warn => "33",
            Level::Info => "32",
        }
    }
}

/// The lines of one message as they are printed, without colour.
fn render(level: Level, message: &str, colour: bool) -> String {
    let tag = if colour {
        format!("\x1b[{}m{}\x1b[0m", level.colour(), level.tag())
    } else {
        level.tag().to_string()
    };
    let pad = " ".repeat(level.tag().len());
    let mut out = String::new();
    for (i, line) in message.lines().enumerate() {
        out.push_str(if i == 0 { &tag } else { &pad });
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Write one message to stderr.
pub fn emit(level: Level, message: &str) {
    let stderr = std::io::stderr();
    let colour = stderr.is_terminal() && std::env::var_os("NO_COLOR").is_none();
    // A closed stderr must not turn a finished ceremony step into a panic.
    let _ = stderr
        .lock()
        .write_all(render(level, message, colour).as_bytes());
}

/// Log an error.
#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Error, &format!($($arg)*)) };
}

/// Log a warning.
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Warn, &format!($($arg)*)) };
}

/// Log what the run is doing.
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Info, &format!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_level_has_its_own_fixed_width_tag() {
        let tags: Vec<_> = [Level::Error, Level::Warn, Level::Info]
            .map(Level::tag)
            .to_vec();
        assert!(tags.iter().all(|t| t.len() == 7), "{tags:?}");
        let mut unique = tags.clone();
        unique.dedup();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn a_line_is_the_tag_then_the_message() {
        assert_eq!(render(Level::Warn, "odd", false), "[WARN ] odd\n");
    }

    #[test]
    fn continuation_lines_are_indented_under_the_first() {
        assert_eq!(
            render(Level::Error, "a\nb", false),
            "[ERROR] a\n        b\n"
        );
    }

    #[test]
    fn colour_wraps_the_tag_only() {
        let s = render(Level::Error, "x", true);
        assert_eq!(s, "\x1b[31m[ERROR]\x1b[0m x\n");
    }
}
