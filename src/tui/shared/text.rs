//! Text-measurement helpers for TUI layout.

use ratatui::buffer::Buffer;
use ratatui::style::Style;
use ratatui::text::Line;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Map a character to a safe single-row terminal cell character, or `None` to drop it.
///
/// Control characters (C0/DEL/C1 — including `ESC`, `BEL`, `\r`, `\n`) panic
/// `ratatui_core`'s `CellWidth` check in debug builds and can inject raw
/// terminal escape sequences in release builds. Unicode bidi controls and
/// paragraph/line separators can visually spoof rendered text. Tabs become a
/// single space; all other control/bidi characters are dropped.
#[must_use]
pub(crate) fn sanitize_cell_char(ch: char) -> Option<char> {
    if ch == '\t' {
        Some(' ')
    } else if ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
        )
    {
        None
    } else {
        Some(ch)
    }
}

/// Display width of `s` after [`sanitize_cell_char`] filtering.
#[must_use]
pub(crate) fn sanitized_display_width(s: &str) -> usize {
    s.chars()
        .filter_map(sanitize_cell_char)
        .map(|ch| UnicodeWidthChar::width(ch).unwrap_or(0))
        .sum()
}

/// Write one sanitized character to `buf` at `(*cx, y)` if it fits before `limit`.
///
/// Returns `true` if the caller should continue rendering (including when a
/// control/zero-width character was safely skipped), or `false` if the
/// character would overflow `limit`.
pub(crate) fn write_cell_char(
    buf: &mut Buffer,
    cx: &mut u16,
    y: u16,
    limit: u16,
    ch: char,
    style: Style,
) -> bool {
    let Some(safe) = sanitize_cell_char(ch) else {
        return true;
    };
    let w = UnicodeWidthChar::width(safe).unwrap_or(0) as u16;
    if w == 0 {
        return true;
    }
    if *cx + w > limit {
        return false;
    }
    if let Some(cell) = buf.cell_mut((*cx, y)) {
        cell.set_char(safe).set_style(style);
    }
    *cx += w;
    true
}

/// Count + noun with naive `s` pluralization: `"1 algorithm"`,
/// `"3 algorithms"`. The one place count strings are built, so "1 items" /
/// "[1 suites]"-style grammar bugs cannot recur. Irregular nouns are not
/// needed by any current caller.
#[must_use]
pub(crate) fn count_noun(n: usize, singular: &str) -> String {
    if n == 1 {
        format!("1 {singular}")
    } else {
        format!("{n} {singular}s")
    }
}

/// Number of terminal rows `lines` occupy when rendered with `Wrap { trim: false }`
/// at `width` columns.
///
/// Detail panels render wrapped text but historically bounded scrolling by the
/// *logical* line count (`lines.len()`), so wrapped overflow (long CVE descriptions,
/// URLs) was unreachable and the scrollbar was mis-sized. This counts the *wrapped*
/// rows so callers can compute a correct `max_scroll` and scrollbar length.
///
/// Greedy word-wrap approximating ratatui's `WordWrapper`: a word that would overflow
/// the current row starts a new one, and a word longer than a full row is hard-broken.
#[must_use]
pub(crate) fn wrapped_line_count(lines: &[Line<'_>], width: u16) -> usize {
    if width == 0 {
        return lines.len().max(1);
    }
    let w = width as usize;
    lines
        .iter()
        .map(|line| wrapped_rows(line, w))
        .sum::<usize>()
        .max(1)
}

fn wrapped_rows(line: &Line<'_>, w: usize) -> usize {
    let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
    if text.is_empty() {
        return 1; // a blank line still occupies one row
    }
    let mut rows = 1usize;
    let mut col = 0usize;
    // `split_inclusive(' ')` keeps the trailing space attached to each word, matching
    // how the wrapper carries whitespace when `trim` is false.
    for word in text.split_inclusive(' ') {
        let word_w = UnicodeWidthStr::width(word);
        if word_w <= w {
            if col + word_w > w {
                rows += 1;
                col = word_w;
            } else {
                col += word_w;
            }
        } else {
            // Word longer than a row: place graphemes greedily, breaking as needed.
            for ch in word.chars() {
                let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
                if col + cw > w {
                    rows += 1;
                    col = 0;
                }
                col += cw;
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::{count_noun, wrapped_line_count};
    use ratatui::text::Line;

    #[test]
    fn short_line_is_one_row() {
        assert_eq!(wrapped_line_count(&[Line::from("hello world")], 20), 1);
    }

    #[test]
    fn wraps_on_word_boundary_like_ratatui() {
        // Matches ratatui's Paragraph::line_count doc example ("Hello World" @ 10 => 2).
        assert_eq!(wrapped_line_count(&[Line::from("Hello World")], 10), 2);
    }

    #[test]
    fn long_unbroken_word_is_hard_broken() {
        // 10 columns / width 4 => 3 rows (a long URL/token).
        assert_eq!(wrapped_line_count(&[Line::from("abcdefghij")], 4), 3);
    }

    #[test]
    fn empty_and_multiple_lines() {
        assert_eq!(wrapped_line_count(&[Line::from("")], 10), 1);
        // Two lines that each wrap to 2 rows at width 10 => 4.
        let lines = [Line::from("Hello World"), Line::from("Hello World")];
        assert_eq!(wrapped_line_count(&lines, 10), 4);
    }

    #[test]
    fn zero_width_falls_back_to_logical_count() {
        assert_eq!(
            wrapped_line_count(&[Line::from("a"), Line::from("b")], 0),
            2
        );
    }

    #[test]
    fn count_noun_pluralizes_on_anything_but_one() {
        assert_eq!(count_noun(1, "algorithm"), "1 algorithm");
        assert_eq!(count_noun(3, "algorithm"), "3 algorithms");
        assert_eq!(count_noun(0, "suite"), "0 suites");
        assert_eq!(count_noun(1, "error"), "1 error");
    }

    #[test]
    fn sanitize_cell_char_drops_controls_and_bidi_and_maps_tab() {
        use super::{sanitize_cell_char, sanitized_display_width, write_cell_char};
        use ratatui::buffer::Buffer;
        use ratatui::layout::Rect;
        use ratatui::style::Style;

        assert_eq!(sanitize_cell_char('\t'), Some(' '));
        for dropped in [
            '\x1b', '\x07', '\r', '\n', '\0', '\x7f', '\u{0085}', '\u{202E}', '\u{2066}',
            '\u{2028}', '\u{2029}',
        ] {
            assert_eq!(sanitize_cell_char(dropped), None, "must drop {dropped:?}");
        }
        assert_eq!(sanitize_cell_char('A'), Some('A'));
        assert_eq!(sanitize_cell_char('日'), Some('日'));

        // Width ignores dropped controls and counts tab as 1, CJK as 2.
        assert_eq!(sanitized_display_width("a\x1b[31m\t日\u{202E}"), 8);

        // write_cell_char must never emit control chars into cells and must skip
        // zero-width variation selectors without overwriting the prior glyph.
        let mut buf = Buffer::empty(Rect::new(0, 0, 12, 1));
        let mut cx = 0;
        for ch in "a\x1b\u{fe0f}b\t🔥".chars() {
            assert!(write_cell_char(
                &mut buf,
                &mut cx,
                0,
                12,
                ch,
                Style::default()
            ));
        }
        assert_eq!(
            buf.cell((0, 0)).map(ratatui::buffer::Cell::symbol),
            Some("a")
        );
        assert_eq!(
            buf.cell((1, 0)).map(ratatui::buffer::Cell::symbol),
            Some("b")
        );
        assert_eq!(
            buf.cell((2, 0)).map(ratatui::buffer::Cell::symbol),
            Some(" ")
        );
        assert_eq!(
            buf.cell((3, 0)).map(ratatui::buffer::Cell::symbol),
            Some("🔥")
        );
        // Buffer::diff exercises ratatui_core's CellWidth debug assert.
        let empty = Buffer::empty(Rect::new(0, 0, 12, 1));
        assert!(!empty.diff(&buf).is_empty());
    }
}
