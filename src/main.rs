//! rustscan-gui: a lightweight native-Rust TCP connect scanner with an egui
//! front end.

mod app;
mod engine;
mod port_lists;
mod ports;
mod targets;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([820.0, 480.0])
            .with_title("rustscan-gui"),
        ..Default::default()
    };
    eframe::run_native(
        "rustscan-gui",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
