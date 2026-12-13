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

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([820.0, 480.0])
            .with_title("ipsweep")
            // Must match the desktop file name, `id.devzone.ipsweep.desktop`:
            // GNOME on Wayland matches the running window to its entry by app
            // id, and without this the icon shows in the menu but not on the
            // window.
            .with_app_id("id.devzone.ipsweep"),
        ..Default::default()
    };
    eframe::run_native(
        "ipsweep",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
