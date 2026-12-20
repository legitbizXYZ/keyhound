//! Previews of a match in its surroundings, with every known value hidden on request.

use aho_corasick::AhoCorasick;

/// A byte range of the source text and what to show instead of it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Redaction<'a> {
    pub start: usize,
    pub end: usize,
    pub with: &'a str,
}

/// Sorts and merges overlapping redactions so every covered byte is hidden exactly
/// once. A merged range shows the replacement of its longest member.
pub(crate) fn merge_redactions(mut spans: Vec<Redaction>) -> Vec<Redaction> {
    spans.retain(|r| r.start < r.end);
    spans.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut out: Vec<(Redaction, usize)> = Vec::with_capacity(spans.len());
    for r in spans {
        let len = r.end - r.start;
        match out.last_mut() {
            Some((last, longest)) if r.start < last.end => {
                last.end = last.end.max(r.end);
                if len > *longest {
                    *longest = len;
                    last.with = r.with;
                }
            }
            _ => out.push((r, len)),
        }
    }
    out.into_iter().map(|(r, _)| r).collect()
}

/// Every occurrence of the given `(value, replacement)` pairs in `text`, found in one
/// pass. Catches copies no rule matched in place (`x<token>`, a comment, ...).
pub(crate) fn find_copies<'a>(text: &str, values: &[(&str, &'a str)]) -> Vec<Redaction<'a>> {
    let values: Vec<_> = values.iter().filter(|(v, _)| !v.is_empty()).collect();
    if values.is_empty() {
        return Vec::new();
    }
    let Ok(finder) = AhoCorasick::new(values.iter().map(|(v, _)| v)) else {
        return Vec::new(); // only on absurd sizes; the matches themselves stay hidden
    };
    finder
        .find_overlapping_iter(text)
        .map(|m| Redaction {
            start: m.start(),
            end: m.end(),
            with: values[m.pattern().as_usize()].1,
        })
        .collect()
}

/// A match rendered with what surrounds it.
pub(crate) struct Rendered {
    pub left: String,
    pub value: String,
    pub right: String,
    /// More (non-blank) text follows on that side.
    pub more_left: bool,
    pub more_right: bool,
}

/// Renders `anchor` and up to `max` characters on each side of it within `region`,
/// with `spans` (merged and sorted) replaced. Spans are replaced whole, so an edge
/// never cuts through a hidden value.
pub(crate) fn render_around(
    text: &str,
    region: (usize, usize),
    anchor: (usize, usize),
    spans: &[Redaction],
    max: usize,
) -> Rendered {
    let anchor_start = anchor.0.min(text.len());
    let anchor_end = anchor.1.clamp(anchor_start, text.len());
    let covering = spans.partition_point(|r| r.end <= anchor_start);
    let hidden = spans
        .get(covering)
        .filter(|r| r.start <= anchor_start && anchor_start < r.end);
    let (value, (lo, hi), next) = match hidden {
        Some(r) => (
            r.with.to_string(),
            (r.start.max(region.0), r.end.clamp(region.0, region.1)),
            covering + 1,
        ),
        None => {
            // If any redaction spans overlap inside an unredacted anchor, apply them
            // to the rendered value and skip past them so they aren't re-emitted on the right.
            let mut value = String::new();
            let mut vpos = anchor_start;
            let mut next_span = covering;
            while let Some(r) = spans.get(next_span).filter(|r| r.start < anchor_end) {
                if r.start > vpos {
                    value.push_str(&text[vpos..r.start]);
                }
                value.push_str(r.with);
                vpos = r.end;
                next_span += 1;
            }
            if vpos < anchor_end {
                value.push_str(&text[vpos..anchor_end]);
            }
            let hi = vpos.max(anchor_end);
            let lo = anchor_start.max(region.0);
            (value, (lo, hi.max(lo)), next_span)
        }
    };

    // Leftwards, pieces in reverse order.
    let mut pieces: Vec<&str> = Vec::new();
    let mut room = max;
    let mut pos = lo;
    let mut before = spans[..covering].iter().rev();
    let left_end = loop {
        let span = before.next().filter(|r| r.end > region.0);
        let gap_start = span.map_or(region.0, |r| r.end.min(pos)).max(region.0);
        let (kept, cut) = last_chars(&text[gap_start..pos], room);
        pieces.push(kept);
        room -= kept.chars().count();
        if cut {
            break pos - kept.len();
        }
        match span {
            Some(r) if room > 0 && r.start < pos => {
                pieces.push(r.with);
                room = room.saturating_sub(r.with.chars().count());
                pos = r.start.max(region.0);
            }
            _ => break gap_start,
        }
        if pos <= region.0 {
            break region.0;
        }
    };
    let left: String = pieces.iter().rev().copied().collect();

    // Rightwards.
    let mut right = String::new();
    let mut room = max;
    let mut pos = hi.min(region.1.max(hi));
    let limit = region.1.max(pos);
    let mut after = spans[next..].iter();
    let right_end = loop {
        let span = after.next().filter(|r| r.start < limit);
        let gap_end = span.map_or(limit, |r| r.start.max(pos)).min(limit);
        let (kept, cut) = first_chars(&text[pos..gap_end], room);
        right.push_str(kept);
        room -= kept.chars().count();
        if cut {
            break pos + kept.len();
        }
        match span {
            Some(r) if room > 0 => {
                right.push_str(r.with);
                room = room.saturating_sub(r.with.chars().count());
                pos = r.end.clamp(gap_end, limit);
            }
            _ => break gap_end,
        }
        if pos >= limit {
            break limit;
        }
    };

    Rendered {
        left,
        value,
        right,
        more_left: !text[region.0..left_end.max(region.0)].trim().is_empty(),
        more_right: right_end < region.1 && !text[right_end..region.1].trim().is_empty(),
    }
}

/// The first `n` characters of `s`, and whether anything was left out.
fn first_chars(s: &str, n: usize) -> (&str, bool) {
    match s.char_indices().nth(n) {
        Some((i, _)) => (&s[..i], true),
        None => (s, false),
    }
}

/// The last `n` characters of `s`, and whether anything was left out.
fn last_chars(s: &str, n: usize) -> (&str, bool) {
    if n == 0 {
        return (&s[s.len()..], !s.is_empty());
    }
    match s.char_indices().rev().nth(n - 1) {
        Some((i, _)) => (&s[i..], i > 0),
        None => (s, false),
    }
}

/// Collapses whitespace runs to single spaces.
pub(crate) fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if !c.is_ascii_whitespace() {
            out.push(c);
        } else if !out.ends_with(' ') {
            out.push(' ');
        }
    }
    out
}

/// The first / last `n` characters, as owned strings.
pub(crate) fn head(s: &str, n: usize) -> &str {
    first_chars(s, n).0
}

pub(crate) fn tail(s: &str, n: usize) -> &str {
    last_chars(s, n).0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: usize, end: usize, with: &str) -> Redaction<'_> {
        Redaction { start, end, with }
    }

    fn show(text: &str, anchor: (usize, usize), spans: &[Redaction], max: usize) -> String {
        let x = render_around(text, (0, text.len()), anchor, spans, max);
        format!(
            "{}{}[{}]{}{}",
            if x.more_left { "<" } else { "" },
            x.left,
            x.value,
            x.right,
            if x.more_right { ">" } else { "" }
        )
    }

    #[test]
    fn test_merge_redactions_covers_partial_overlaps() {
        let m = merge_redactions(vec![
            r(8, 20, "B"),
            r(0, 10, "A"),
            r(30, 30, "empty"),
            r(40, 42, "C"),
        ]);
        let got: Vec<_> = m.iter().map(|x| (x.start, x.end, x.with)).collect();
        assert_eq!(got, [(0, 20, "B"), (40, 42, "C")]);
    }

    #[test]
    fn test_render_hides_values_and_their_copies() {
        let text = "a=SECRETONE b=SECRETTWO # was SECRETONE";
        let values = [("SECRETONE", "S1**"), ("SECRETTWO", "S2**")];
        let spans = merge_redactions(find_copies(text, &values));
        assert_eq!(
            show(text, (14, 23), &spans, 99),
            "a=S1** b=[S2**] # was S1**"
        );
        assert_eq!(show(text, (14, 23), &spans, 4), "<S1** b=[S2**] # w>");
        assert_eq!(show(text, (14, 23), &[], 3), "< b=[SECRETTWO] # >");
    }

    #[test]
    fn test_render_respects_the_region_and_char_boundaries() {
        let text = "é漢 x\nüSECRETß\ny 漢é";
        let s = text.find("SECRET").unwrap();
        let line = (text.find('ü').unwrap(), text.find("\ny").unwrap());
        for max in 0..6 {
            let x = render_around(text, line, (s, s + 6), &[], max);
            assert_eq!(
                (x.left.as_str(), x.right.as_str()),
                if max == 0 { ("", "") } else { ("ü", "ß") }
            );
            for anchor in [(s, s + 6), (0, 2), (text.len() - 2, text.len())] {
                for span in [vec![], vec![r(s, s + 6, "*")], vec![r(0, text.len(), "*")]] {
                    render_around(text, (0, text.len()), anchor, &span, max);
                    render_around(text, line, (s, s + 6), &span, max);
                }
            }
        }
    }

    #[test]
    fn test_collapse_whitespace() {
        assert_eq!(collapse_whitespace("a \n\t b\r\nc"), "a b c");
        assert_eq!(
            (head("héllo", 2), tail("héllo", 2), tail("x", 9)),
            ("hé", "lo", "x")
        );
    }
}
