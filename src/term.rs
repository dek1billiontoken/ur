//! Terminal rendering for people: a source excerpt under each diagnostic and a test bar.
//!
//! Drawn with plain ASCII. Output that is piped or redirected stays exactly as
//! `Diagnostic::format_human` writes it, so scripts and CI logs don't change.
//! `ISURUS_DISPLAY=rich|plain` overrides the choice, and `NO_COLOR` turns colour off.

use crate::diag::Diagnostic;
use std::io::IsTerminal;

const RED: &str = "1;31";
const GREEN: &str = "1;32";
const BLUE: &str = "1;34";
const CYAN: &str = "36";

/// Longest source excerpt shown, in characters.
const MAX_EXCERPT: usize = 100;
const BAR_WIDTH: usize = 30;

#[derive(Clone, Copy)]
struct Style {
    rich: bool,
    color: bool,
}

impl Style {
    fn detect(is_terminal: bool) -> Self {
        let rich = match std::env::var("ISURUS_DISPLAY").as_deref() {
            Ok("rich") => true,
            Ok("plain") => false,
            _ => is_terminal,
        };
        let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        // The legacy Windows console prints escape codes as text.
        let ansi = !cfg!(windows) || set("WT_SESSION") || set("TERM");
        Style {
            rich,
            color: rich && is_terminal && ansi && !dumb && !set("NO_COLOR"),
        }
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}

/// Prints one diagnostic to stderr.
pub fn eprint_diag(d: &Diagnostic) {
    let style = Style::detect(std::io::stderr().is_terminal());
    if !style.rich {
        eprintln!("{}", d.format_human());
        return;
    }
    let source = std::fs::read_to_string(&d.file).ok();
    eprintln!("{}", render_diag(d, source.as_deref(), style));
}

/// Prints a pass/fail bar to stdout after a test report, on terminals only.
pub fn print_test_bar(passed: usize, total: usize) {
    let style = Style::detect(std::io::stdout().is_terminal());
    if style.rich && total > 0 {
        println!("{}", render_bar(passed, total, style));
    }
}

fn render_diag(d: &Diagnostic, source: Option<&str>, style: Style) -> String {
    let mut out = format!(
        "{} {}:{}:{}: {}",
        style.paint(RED, &format!("[{}]", d.code)),
        d.file,
        d.line,
        d.col,
        d.message
    );
    // 1:1 marks a problem with the whole file, such as a checksum mismatch.
    let line = source
        .filter(|_| d.col > 0 && (d.line, d.col) != (1, 1))
        .and_then(|s| s.lines().nth(d.line.checked_sub(1)?));
    if let Some(line) = line {
        out.push_str(&render_excerpt(line, d.line, d.col, style));
    }
    if let Some(patch) = &d.suggested_patch {
        out.push_str(&format!("\n  {} {}", style.paint(CYAN, "hint:"), patch));
    }
    out
}

fn render_excerpt(line: &str, line_no: usize, col: usize, style: Style) -> String {
    let chars: Vec<char> = line.trim_end().chars().collect();
    let at = (col - 1).min(chars.len());
    let mut end = at;
    while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
        end += 1;
    }
    let end = end.max(at + 1);

    let start = if chars.len() > MAX_EXCERPT { at.saturating_sub(MAX_EXCERPT / 2) } else { 0 };
    let stop = chars.len().min(start + MAX_EXCERPT);
    let lead = if start > 0 { "..." } else { "" };
    let tail = if stop < chars.len() { "..." } else { "" };

    let clean = |c: char| match c {
        '\t' => ' ',
        c if is_unsafe_to_print(c) => '?',
        c => c,
    };
    let text: String = chars[start..stop].iter().copied().map(clean).collect();
    let width = |from: usize, to: usize| -> usize {
        chars[from.min(stop)..to.min(stop)].iter().map(|&c| char_width(clean(c))).sum()
    };
    let pad = " ".repeat(lead.len() + width(start, at));
    let mark = format!("^{}", "~".repeat(width(at, end).saturating_sub(1)));

    let number = line_no.to_string();
    let gutter = " ".repeat(number.len());
    let bar = style.paint(BLUE, "|");
    format!(
        "\n {gutter} {bar}\n {} {bar} {lead}{text}{tail}\n {gutter} {bar} {pad}{}",
        style.paint(BLUE, &number),
        style.paint(RED, &mark)
    )
}

fn render_bar(passed: usize, total: usize, style: Style) -> String {
    // Rounds down, so the bar is full only when every test passed.
    let filled = passed.min(total) * BAR_WIDTH / total;
    let color = if passed == total { GREEN } else { RED };
    let bar = format!("{}{}", "#".repeat(filled), "-".repeat(BAR_WIDTH - filled));
    format!("[{}] {}/{} passed", style.paint(color, &bar), passed, total)
}

/// Control and bidirectional characters could rewrite or reorder what the terminal shows.
fn is_unsafe_to_print(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// Terminal columns used by a character: 0 for combining marks (including Thai vowels
/// and tone marks), 2 for East Asian wide characters and emoji, otherwise 1.
fn char_width(c: char) -> usize {
    match c {
        '\u{0300}'..='\u{036f}'
        | '\u{0e31}'
        | '\u{0e34}'..='\u{0e3a}'
        | '\u{0e47}'..='\u{0e4e}'
        | '\u{fe00}'..='\u{fe0f}' => 0,
        '\u{1100}'..='\u{115f}'
        | '\u{2e80}'..='\u{a4cf}'
        | '\u{ac00}'..='\u{d7a3}'
        | '\u{f900}'..='\u{faff}'
        | '\u{fe30}'..='\u{fe6f}'
        | '\u{ff00}'..='\u{ff60}'
        | '\u{ffe0}'..='\u{ffe6}'
        | '\u{1f300}'..='\u{1f64f}'
        | '\u{1f900}'..='\u{1f9ff}'
        | '\u{20000}'..='\u{3fffd}' => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASCII: Style = Style { rich: true, color: false };

    fn diag(line: usize, col: usize) -> Diagnostic {
        Diagnostic::new("E201_UNKNOWN_SYMBOL", "a.isr", line, col, "unknown").with_patch("fix it")
    }

    #[test]
    fn excerpt_points_at_the_symbol() {
        let got = render_diag(&diag(2, 9), Some("mod a\nlet x = total\n"), ASCII);
        assert_eq!(
            got,
            "[E201_UNKNOWN_SYMBOL] a.isr:2:9: unknown\n   |\n 2 | let x = total\n   |         ^~~~~\n  hint: fix it"
        );
    }

    #[test]
    fn first_line_and_hint_match_plain_output() {
        let d = diag(1, 1);
        assert_eq!(render_diag(&d, Some("mod a\n"), ASCII), d.format_human());
        assert_eq!(render_diag(&diag(9, 9), Some("mod a\n"), ASCII), diag(9, 9).format_human());
        assert_eq!(render_diag(&diag(0, 0), Some("mod a\n"), ASCII), diag(0, 0).format_human());
        assert_eq!(render_diag(&diag(2, 2), None, ASCII), diag(2, 2).format_human());
    }

    #[test]
    fn caret_lines_up_after_thai_and_wide_text() {
        // "ที่" is one column (two marks sit above the consonant); "中" is two.
        let got = render_excerpt("\"ที่中\" x", 1, 8, ASCII);
        assert!(got.ends_with("\n   |       ^"), "{got}");
    }

    #[test]
    fn long_lines_are_cropped_around_the_caret() {
        let line = format!("{}bad{}", " ".repeat(300), "y".repeat(300));
        let got = render_excerpt(&line, 7, 301, ASCII);
        for row in got.lines() {
            assert!(row.chars().count() <= MAX_EXCERPT + 12, "{row}");
        }
        let rows: Vec<&str> = got.lines().collect();
        assert_eq!(rows[2].find("bad"), rows[3].find('^'));
    }

    #[test]
    fn source_cannot_inject_terminal_escapes() {
        let got = render_excerpt("x \u{1b}[2J\u{202e}y", 1, 1, ASCII);
        assert!(got.contains("x ?[2J?y"), "{got}");
    }

    #[test]
    fn bar_is_full_only_when_everything_passed() {
        assert_eq!(render_bar(3, 3, ASCII), format!("[{}] 3/3 passed", "#".repeat(30)));
        assert!(render_bar(999, 1000, ASCII).contains("#-]"));
        assert_eq!(render_bar(0, 2, ASCII), format!("[{}] 0/2 passed", "-".repeat(30)));
    }
}
