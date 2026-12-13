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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    /// Ascending sort, and the Start button.
    Up,
    /// Descending sort.
    Down,
    /// The Stop button. A cross, explicitly not a square.
    Cross,
}

/// The three corners of a filled triangle inside `rect`.
///
/// Apex up means the single vertex is at the top centre and the base runs along
/// the bottom edge; apex down is the mirror. epaint has `Shape::triangle`, but
/// it rotates about the centre, which leaves the apex off the vertical axis for
/// a non-square box. Computing the corners keeps the marker's direction exact,
/// and testable.
pub fn triangle(rect: Rect, up: bool) -> [Pos2; 3] {
    let (apex_y, base_y) = if up {
        (rect.top(), rect.bottom())
    } else {
        (rect.bottom(), rect.top())
    };
    [
        pos2(rect.center().x, apex_y),
        pos2(rect.left(), base_y),
        pos2(rect.right(), base_y),
    ]
}

/// The two strokes of a cross inside `rect`, crossing at its centre.
pub fn cross(rect: Rect) -> [(Pos2, Pos2); 2] {
    let r = rect.shrink(rect.width() * CROSS_INSET);
    [
        (r.left_top(), r.right_bottom()),
        (r.right_top(), r.left_bottom()),
    ]
}

/// Paint `icon` inside `rect`. Nothing here can render as a missing glyph.
pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    // Whole points: a shape on a half-pixel edge is drawn blurred at 1x, which
    // is exactly what a 7 pt marker cannot afford.
    let rect = rect.round();
    match icon {
        Icon::Up | Icon::Down => {
            painter.add(Shape::convex_polygon(
                triangle(rect, icon == Icon::Up).to_vec(),
                color,
                Stroke::NONE,
            ));
        }
        Icon::Cross => {
            let stroke = Stroke::new((rect.width() * CROSS_WEIGHT).max(1.0), color);
            for (from, to) in cross(rect) {
                painter.add(Shape::line_segment([from, to], stroke));
            }
        }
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
        let color = if enabled {
            ui.visuals().text_color()
        } else {
            ui.visuals().weak_text_color()
        };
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
        let [apex, left, right] = triangle(rect, true);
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
        let [apex, left, right] = triangle(rect, false);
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
        for up in [true, false] {
            let [apex, left, right] = triangle(rect, up);
            assert_eq!(apex.x, rect.center().x, "up={up}");
            assert_eq!(left.x + right.x, rect.left() + rect.right(), "up={up}");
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
