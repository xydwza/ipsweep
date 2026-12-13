//! The few shapes the UI paints instead of typing.
//!
//! egui draws a character it cannot find as a tofu box, and the bundled faces
//! do not agree on which symbols they carry: the sort arrows are in Hack but
//! not in Ubuntu-Light, which is what a table header renders with. Rather than
//! hunt for a character that happens to be in the right face, the handful of
//! shapes this UI needs are drawn. A painted triangle cannot go missing.
//!
//! The geometry is kept in pure functions so the direction of the arrow and the
//! symmetry of the cross are unit-testable without a window.

use egui::{Color32, Painter, Pos2, Rect, Response, Shape, Stroke, Ui, Vec2, pos2};

/// The square a sort marker is painted inside, in points. Small enough to sit
/// beside a title in a 22 pt header without widening the column.
const MARKER: f32 = 7.0;
/// The square a button icon is painted inside.
const ICON: f32 = 9.0;
/// How far the button icon sits from the button's left edge.
const ICON_INSET: f32 = 11.0;
/// The cross is inset by this fraction of its box, so it reads as a cross
/// rather than as a filled diamond.
const CROSS_INSET: f32 = 0.12;
/// Cross stroke width, as a fraction of the box.
const CROSS_WEIGHT: f32 = 0.16;

/// The Start button's green on the dark theme.
///
/// A mid green is what makes a triangle read as "play" rather than "up", and
/// green is the colour every media player uses for it. Chosen against the
/// button's own background — `widgets.inactive.weak_bg_fill`, grey 50 in the
/// dark theme — not the window behind it, because the button is what the icon
/// sits on. Contrast there is about 3.8:1, comfortably over the 3:1 that
/// WCAG asks of a graphical object.
pub const PLAY_GREEN_DARK: Color32 = Color32::from_rgb(0x2e, 0xa0, 0x43);

/// The Start button's green on the light theme.
///
/// The same green cannot serve both themes: the light theme's button is grey
/// 230, and a green light enough to stand out on grey 50 sits at only about
/// 2.7:1 on grey 230 — under the 3:1 a graphical object needs. This one is
/// about 4.1:1 there. No single luminance clears 3:1 on both, so the colour
/// follows the theme like the text around it does.
pub const PLAY_GREEN_LIGHT: Color32 = Color32::from_rgb(0x1a, 0x7f, 0x37);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    /// Ascending sort.
    Up,
    /// Descending sort.
    Down,
    /// The Start button. A play triangle, pointing right.
    Play,
    /// The Stop button. A cross, explicitly not a square.
    Cross,
}

/// Which edge of a box a triangle's apex sits on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Top,
    Bottom,
    Right,
}

/// The three corners of a filled triangle inside `rect`.
///
/// `apex` names the edge the single vertex sits on, centred on that edge, with
/// the base running along the opposite one. epaint has `Shape::triangle`, but
/// it rotates about the centre, which leaves the apex off axis for a non-square
/// box. Computing the corners keeps the direction exact, and testable.
pub fn triangle(rect: Rect, apex: Side) -> [Pos2; 3] {
    match apex {
        Side::Top => [
            pos2(rect.center().x, rect.top()),
            rect.left_bottom(),
            rect.right_bottom(),
        ],
        Side::Bottom => [
            pos2(rect.center().x, rect.bottom()),
            rect.left_top(),
            rect.right_top(),
        ],
        Side::Right => [
            pos2(rect.right(), rect.center().y),
            rect.left_top(),
            rect.left_bottom(),
        ],
    }
}

/// The two strokes of a cross inside `rect`, crossing at its centre.
pub fn cross(rect: Rect) -> [(Pos2, Pos2); 2] {
    let r = rect.shrink(rect.width() * CROSS_INSET);
    [
        (r.left_top(), r.right_bottom()),
        (r.right_top(), r.left_bottom()),
    ]
}

/// Which way an icon's triangle points.
///
/// `None` for the icon that is not a triangle at all. Split out of `paint` so
/// the mapping from icon to direction is testable without a painter —
/// otherwise the Start button could quietly go back to pointing up.
fn apex(icon: Icon) -> Option<Side> {
    match icon {
        Icon::Up => Some(Side::Top),
        Icon::Down => Some(Side::Bottom),
        Icon::Play => Some(Side::Right),
        Icon::Cross => None,
    }
}

/// Paint `icon` inside `rect`. Nothing here can render as a missing glyph.
pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    // Whole points: a shape on a half-pixel edge is drawn blurred at 1x, which
    // is exactly what a 7 pt marker cannot afford.
    let rect = rect.round();
    match apex(icon) {
        Some(apex) => {
            painter.add(Shape::convex_polygon(
                triangle(rect, apex).to_vec(),
                color,
                Stroke::NONE,
            ));
        }
        None => {
            let stroke = Stroke::new((rect.width() * CROSS_WEIGHT).max(1.0), color);
            for (from, to) in cross(rect) {
                painter.add(Shape::line_segment([from, to], stroke));
            }
        }
    }
}

/// The colour an icon is painted in.
///
/// `enabled` is checked first, so a disabled button's icon is greyed out and the
/// green below is only ever reached by a button that can actually be pressed.
/// Only Play is coloured: the rest follow the theme's text colour, so they
/// invert with the theme like every other label does.
fn color(icon: Icon, enabled: bool, visuals: &egui::Visuals) -> Color32 {
    if !enabled {
        return visuals.weak_text_color();
    }
    match icon {
        Icon::Play if visuals.dark_mode => PLAY_GREEN_DARK,
        Icon::Play => PLAY_GREEN_LIGHT,
        _ => visuals.text_color(),
    }
}

/// A sort marker beside a column title.
///
/// It allocates its own square rather than being appended to the title string,
/// so the title's baseline is the same whether or not the column is sorted.
pub fn marker(ui: &mut Ui, up: bool) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(MARKER), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        let icon = if up { Icon::Up } else { Icon::Down };
        paint(ui.painter(), rect, icon, ui.visuals().text_color());
    }
    response
}

/// A button whose icon is painted, not typed.
pub fn icon_button(ui: &mut Ui, enabled: bool, icon: Icon, label: &str) -> Response {
    // The leading spaces reserve the icon's room inside the button; the shape
    // is painted over them afterwards.
    let response = ui.add_enabled(enabled, egui::Button::new(format!("   {label}")));
    if ui.is_rect_visible(response.rect) {
        let color = color(icon, enabled, ui.visuals());
        let rect = Rect::from_center_size(
            pos2(response.rect.left() + ICON_INSET, response.rect.center().y),
            Vec2::splat(ICON),
        );
        paint(ui.painter(), rect, icon, color);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn box_(w: f32, h: f32) -> Rect {
        Rect::from_min_size(pos2(10.0, 20.0), Vec2::new(w, h))
    }

    /// The apex is the single vertex, and it is on the top edge, centred.
    #[test]
    fn an_up_triangle_points_up() {
        let rect = box_(10.0, 10.0);
        let [apex, left, right] = triangle(rect, Side::Top);
        assert_eq!(apex.y, rect.top(), "the apex must sit on the top edge");
        assert_eq!(apex.x, rect.center().x, "the apex must be centred");
        assert_eq!(left.y, rect.bottom(), "the base runs along the bottom");
        assert_eq!(right.y, rect.bottom());
        assert_eq!(left.x, rect.left());
        assert_eq!(right.x, rect.right());
        // The apex is the only point above the other two.
        assert!(apex.y < left.y && apex.y < right.y);
    }

    #[test]
    fn a_down_triangle_is_the_mirror() {
        let rect = box_(10.0, 10.0);
        let [apex, left, right] = triangle(rect, Side::Bottom);
        assert_eq!(
            apex.y,
            rect.bottom(),
            "the apex must sit on the bottom edge"
        );
        assert_eq!(apex.x, rect.center().x);
        assert_eq!(left.y, rect.top(), "the base runs along the top");
        assert_eq!(right.y, rect.top());
        assert!(apex.y > left.y && apex.y > right.y);
    }

    /// A wide box is where a centre-rotating triangle would drift off axis.
    #[test]
    fn the_apex_stays_centred_in_a_wide_box() {
        let rect = box_(40.0, 8.0);
        for apex_side in [Side::Top, Side::Bottom] {
            let [apex, left, right] = triangle(rect, apex_side);
            assert_eq!(apex.x, rect.center().x, "{apex_side:?}");
            assert_eq!(
                left.x + right.x,
                rect.left() + rect.right(),
                "{apex_side:?}"
            );
        }
    }

    /// The Start button's triangle. "Play" means the apex is on the right, and
    /// the base is the pair of vertices down the left edge — a triangle
    /// pointing up is what the owner reported as wrong.
    #[test]
    fn a_play_triangle_points_right() {
        let rect = box_(10.0, 10.0);
        let [apex, top, bottom] = triangle(rect, Side::Right);
        assert_eq!(apex.x, rect.right(), "the apex must sit on the right edge");
        assert_eq!(
            apex.y,
            rect.center().y,
            "the apex must be vertically centred"
        );
        assert_eq!(top.x, rect.left(), "the base runs down the left edge");
        assert_eq!(bottom.x, rect.left());
        assert_eq!(
            top.x, bottom.x,
            "the two base vertices must share an x, or the triangle is skewed"
        );
        assert_eq!(top.y, rect.top());
        assert_eq!(bottom.y, rect.bottom());
        // The apex is the only point to the right of the other two.
        assert!(apex.x > top.x && apex.x > bottom.x);
    }

    /// The mapping `paint` actually uses, so the Start button cannot quietly go
    /// back to pointing up.
    #[test]
    fn the_play_icon_is_the_right_pointing_triangle() {
        assert_eq!(apex(Icon::Play), Some(Side::Right));
        assert_eq!(apex(Icon::Up), Some(Side::Top));
        assert_eq!(apex(Icon::Down), Some(Side::Bottom));
        assert_eq!(apex(Icon::Cross), None, "a cross is not a triangle");
        // And the direction it names really does point right.
        let [tip, a, b] = triangle(box_(10.0, 10.0), apex(Icon::Play).unwrap());
        assert!(tip.x > a.x && tip.x > b.x);
        assert_eq!(a.x, b.x);
    }

    /// A box taller than it is wide is where a right-pointing apex would drift
    /// off the horizontal axis.
    #[test]
    fn a_play_triangle_stays_centred_in_a_tall_box() {
        let rect = box_(8.0, 30.0);
        let [apex, top, bottom] = triangle(rect, Side::Right);
        assert_eq!(apex.y, rect.center().y);
        assert_eq!(apex.y, (top.y + bottom.y) / 2.0);
        assert_eq!(top.x, bottom.x);
        assert!(apex.x > top.x);
    }

    /// And in a wide box the base still spans the full height, so the triangle
    /// is not squashed onto one edge.
    #[test]
    fn a_play_triangle_fills_the_height_of_a_wide_box() {
        let rect = box_(40.0, 9.0);
        let [apex, top, bottom] = triangle(rect, Side::Right);
        assert_eq!(apex.y, rect.center().y);
        assert_eq!(top.y, rect.top());
        assert_eq!(bottom.y, rect.bottom());
        assert_eq!(apex.x, rect.right());
        assert_eq!(top.x, rect.left());
    }

    /// Every direction is a triangle, not a line: three distinct corners.
    #[test]
    fn every_direction_gives_three_distinct_corners() {
        let rect = box_(10.0, 10.0);
        for apex in [Side::Top, Side::Bottom, Side::Right] {
            let corners = triangle(rect, apex);
            assert!(
                corners.iter().all(|p| corners
                    .iter()
                    .filter(|q| *q != p)
                    .all(|q| q.x != p.x || q.y != p.y)),
                "{apex:?} produced a degenerate triangle"
            );
        }
    }

    // ---- the Start button's colour ----

    /// WCAG relative luminance, for the contrast check below.
    fn luminance(c: Color32) -> f32 {
        let channel = |v: u8| {
            let v = v as f32 / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }

    /// The WCAG contrast ratio between two colours.
    fn contrast(a: Color32, b: Color32) -> f32 {
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// The green has to read against the **button's own background**, which is
    /// what the icon is drawn on — not the window behind it. The button is
    /// `widgets.inactive.weak_bg_fill`, and it is grey 50 in the dark theme and
    /// grey 230 in the light one, which is why one green cannot serve both.
    #[test]
    fn the_play_green_contrasts_with_the_button_on_both_themes() {
        for visuals in [egui::Visuals::dark(), egui::Visuals::light()] {
            let background = visuals.widgets.inactive.weak_bg_fill;
            let green = color(Icon::Play, true, &visuals);
            let ratio = contrast(green, background);
            assert!(
                ratio >= 3.0,
                "the play green has only {ratio:.2}:1 against the {:?} theme's \
                 button background; WCAG asks 3:1 of a graphical object",
                if visuals.dark_mode { "dark" } else { "light" }
            );
        }
    }

    /// The two greens are the measured ones, so a later edit cannot quietly
    /// swap in a colour nobody checked.
    #[test]
    fn the_play_green_is_the_colour_that_was_measured() {
        assert_eq!(
            color(Icon::Play, true, &egui::Visuals::dark()),
            PLAY_GREEN_DARK
        );
        assert_eq!(
            color(Icon::Play, true, &egui::Visuals::light()),
            PLAY_GREEN_LIGHT
        );
        assert_eq!(PLAY_GREEN_DARK, Color32::from_rgb(0x2e, 0xa0, 0x43));
        assert_eq!(PLAY_GREEN_LIGHT, Color32::from_rgb(0x1a, 0x7f, 0x37));
        // A green in the sense a person means, not a green channel.
        for green in [PLAY_GREEN_DARK, PLAY_GREEN_LIGHT] {
            assert!(green.g() > green.r() && green.g() > green.b(), "{green:?}");
        }
    }

    /// A disabled button's icon is greyed out, never green: the Start button is
    /// disabled while a scan runs, and a green play triangle there would read as
    /// pressable.
    #[test]
    fn a_disabled_start_button_is_not_green() {
        for visuals in [egui::Visuals::dark(), egui::Visuals::light()] {
            let greyed = color(Icon::Play, false, &visuals);
            assert_ne!(greyed, PLAY_GREEN_DARK, "dark theme");
            assert_ne!(greyed, PLAY_GREEN_LIGHT, "light theme");
            assert_eq!(greyed, visuals.weak_text_color());
            // And the enabled colour really is different, or the flag would be
            // doing nothing.
            assert_ne!(color(Icon::Play, true, &visuals), greyed);
        }
    }

    /// Only Play is coloured. The sort marker and the Stop cross follow the
    /// theme's text colour, as they did before.
    #[test]
    fn only_the_play_icon_is_coloured() {
        for visuals in [egui::Visuals::dark(), egui::Visuals::light()] {
            for icon in [Icon::Up, Icon::Down, Icon::Cross] {
                assert_eq!(
                    color(icon, true, &visuals),
                    visuals.text_color(),
                    "{icon:?} must stay the theme's text colour"
                );
            }
        }
    }

    #[test]
    fn the_cross_has_two_equal_strokes_meeting_at_the_centre() {
        let rect = box_(12.0, 12.0);
        let [(a1, a2), (b1, b2)] = cross(rect);
        let mid = |(p, q): (Pos2, Pos2)| pos2((p.x + q.x) / 2.0, (p.y + q.y) / 2.0);
        assert_eq!(mid((a1, a2)), rect.center());
        assert_eq!(mid((b1, b2)), rect.center());
        let len = |(p, q): (Pos2, Pos2)| ((q.x - p.x).powi(2) + (q.y - p.y).powi(2)).sqrt();
        assert!(
            len((a1, a2)) > 0.0,
            "a stroke of zero length is not a cross"
        );
        assert_eq!(len((a1, a2)), len((b1, b2)), "the strokes must match");
    }

    /// The strokes must be diagonals, not the box's own edges: a cross drawn
    /// edge to edge on a square box would fill it as a diamond.
    #[test]
    fn the_cross_is_inset_from_its_box() {
        let rect = box_(12.0, 12.0);
        for (from, to) in cross(rect) {
            assert!(from.x > rect.left() && to.x < rect.right());
            assert!(from.y > rect.top() && to.y < rect.bottom());
        }
    }

    /// A non-square box still has to cross at its centre.
    #[test]
    fn the_cross_centres_in_a_wide_box() {
        let rect = box_(30.0, 9.0);
        let [(a1, a2), (b1, b2)] = cross(rect);
        for (p, q) in [(a1, a2), (b1, b2)] {
            assert_eq!((p.x + q.x) / 2.0, rect.center().x);
            assert_eq!((p.y + q.y) / 2.0, rect.center().y);
        }
    }
}
