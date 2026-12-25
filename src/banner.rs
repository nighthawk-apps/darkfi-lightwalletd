/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Start screen: the darkfi-lightwalletd logo in plain ASCII, and the
//! terminal's title.

use std::io::{IsTerminal, Write};

/// Cyberpunk teal `#5CE1FF` and wallpaper pink `#C94BB8`.
const CYBER_TEAL: (u8, u8, u8) = (0x5C, 0xE1, 0xFF);
const CYBER_PINK: (u8, u8, u8) = (0xC9, 0x4B, 0xB8);

const NAME: &str = "darkfi-lightwalletd";

const LOGO: &str = r#"
       _.--""""""--._
    .-"      /\      "-.
  .'  _    b_##_d    _  '.
 /   |\db, 7####P ,db/|   \
/     7###b "7P" d###P     \
|    "7####  __  ####P"    |
|      '""' d##b '""'      |
|   _d###b, 7##P ,d###b_   |
|  "7#####P  ""  7#####P"  |
\    "7P" ,db  db, "7P"    /
 \     .d####  ####b.     /
  '.   "7###P  7###P"   .'
    "-._ P"      "7 _.-"
       "--..____..--"
"#;

/// Print the logo and the name when stdout is a terminal. A log file, journald
/// or a container log gets neither: its first line has the name and version.
pub fn print() {
    if std::io::stdout().is_terminal() {
        print!("{}", render(use_color()));
    }
}

/// The logo carries no color, so it takes the terminal's own text color and
/// stays readable on dark and light windows.
fn render(color: bool) -> String {
    let name = if color {
        paint_cyberpunk(NAME)
    } else {
        NAME.to_string()
    };
    format!("{LOGO}\n    {name}\n\n")
}

/// Sweep the text from teal to pink and back.
fn paint_cyberpunk(text: &str) -> String {
    let mut out = String::new();
    for (col, ch) in text.chars().enumerate() {
        let t = ((col as f64 * std::f64::consts::TAU / 28.0).cos() + 1.0) * 0.5;
        let r = blend(CYBER_TEAL.0, CYBER_PINK.0, t);
        let g = blend(CYBER_TEAL.1, CYBER_PINK.1, t);
        let b = blend(CYBER_TEAL.2, CYBER_PINK.2, t);
        out.push_str(&format!("\x1b[38;2;{r};{g};{b}m{ch}"));
    }
    out.push_str("\x1b[0m");
    out
}

fn blend(from: u8, to: u8, t: f64) -> u8 {
    (from as f64 + (to as f64 - from as f64) * t).round() as u8
}

/// Color unless `NO_COLOR` is set (<https://no-color.org>).
fn use_color() -> bool {
    understands_escapes() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}

/// `dumb` prints escape codes as text, and the `linux` console has no title.
fn understands_escapes() -> bool {
    std::env::var("TERM").is_ok_and(|term| !matches!(term.as_str(), "" | "dumb" | "linux"))
}

/// Names the terminal window and tab after the server while it lives, and puts
/// the old title back when dropped. There is no escape code for a tab's icon
/// that common terminals follow, so the logo itself only shows in the window.
pub struct TerminalTitle(());

impl TerminalTitle {
    /// `None` when stdout is not a terminal with a title.
    pub fn set() -> Option<Self> {
        let mut out = std::io::stdout();
        if !out.is_terminal() || !understands_escapes() {
            return None;
        }
        // Save the current title, then set the window's and the tab's.
        let _ = write!(out, "\x1b[22;0t\x1b]0;{NAME}\x07");
        let _ = out.flush();
        Some(Self(()))
    }
}

impl Drop for TerminalTitle {
    fn drop(&mut self) {
        // The empty title is for terminals that cannot save one.
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b]0;\x07\x1b[23;0t");
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_is_plain_ascii_and_narrow() {
        let screen = render(false);
        assert!(screen.is_ascii() && !screen.contains('\x1b'));
        assert!(screen.lines().all(|line| line.len() <= 28));
        assert!(screen.trim_end().ends_with(NAME));
    }

    #[test]
    fn only_the_name_is_painted_from_pink_to_teal() {
        let screen = render(true);
        assert!(screen.contains("\x1b[38;2;201;75;184m"), "no pink #C94BB8");
        assert!(screen.contains("\x1b[38;2;92;225;255m"), "no teal #5CE1FF");
        assert!(screen.ends_with("\x1b[0m\n\n"));

        let (logo, _) = screen.split_once('\x1b').unwrap();
        assert_eq!(logo.trim_end(), LOGO.trim_end());
    }
}
