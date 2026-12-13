//! ipsweep: a lightweight native-Rust TCP connect scanner with an egui
//! front end.

mod app;
mod engine;
mod glyphs;
mod mac;
mod names;
mod netif;
mod port_lists;
mod ports;
mod targets;
mod vendors;
mod wol;

/// The application id, in one place because two things depend on it.
///
/// It must match the desktop file name, `id.devzone.ipsweep.desktop`: GNOME on
/// Wayland matches a running window to its entry by app id, and if the two
/// disagree the icon shows in the menu but not on the window.
///
/// eframe also derives its storage directory from it — `storage_dir(app_id)`,
/// lowercased — so changing this string moves the settings file. The README
/// documents that path, and a test builds it from this constant.
pub const APP_ID: &str = "id.devzone.ipsweep";

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([820.0, 480.0])
            .with_title("ipsweep")
            .with_app_id(APP_ID),
        ..Default::default()
    };
    eframe::run_native(
        "ipsweep",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
