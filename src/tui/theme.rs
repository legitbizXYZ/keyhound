use super::*;

// 256-colour palette: renders the same on every modern terminal.
pub const ACCENT: Color = Color::Indexed(43);
pub const TEXT: Color = Color::Indexed(252);
pub const DIM: Color = Color::Indexed(244);
pub const FAINT: Color = Color::Indexed(239);
pub const SELECTED: Color = Color::Indexed(236);
pub const VALUE: Color = Color::Indexed(222);
pub const OK: Color = Color::Indexed(78);

pub fn severity(sev: Severity) -> Color {
    match sev {
        Severity::Critical => Color::Indexed(203),
        Severity::High => Color::Indexed(209),
        Severity::Medium => Color::Indexed(221),
        Severity::Low => Color::Indexed(110),
    }
}

pub fn severity_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED ",
        Severity::Low => "LOW ",
    }
}

pub fn fg(c: Color) -> Style {
    Style::default().fg(c)
}

pub fn bold(c: Color) -> Style {
    Style::default().fg(c).add_modifier(Modifier::BOLD)
}
