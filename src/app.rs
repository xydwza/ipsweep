//! egui front end. All scan work happens on the tokio runtime; this file only
//! reads the shared state and renders it.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use egui_extras::{Column, TableBuilder};
use tokio::sync::watch;

use crate::engine::{self, ScanConfig, ScanState, Status};
use crate::ports::{self, Preset};
use crate::targets;

const ROW_HEIGHT: f32 = 20.0;
/// Longest port list rendered in a cell before we summarise it. Keeps a
/// 65535-port scan from rebuilding a huge string every frame.
const MAX_PORTS_SHOWN: usize = 40;

pub struct App {
    rt: tokio::runtime::Runtime,
    state: Arc<RwLock<ScanState>>,
    cancel_tx: watch::Sender<bool>,
    scan_task: Option<tokio::task::JoinHandle<()>>,

    target_input: String,
    preset: Preset,
    custom_ports: String,
    timeout_ms: u64,
    concurrency: usize,

    /// Parse errors and export confirmations. Scan progress is derived from
    /// the shared state instead.
    message: Option<(String, bool)>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_theme(egui::Theme::Dark);

        let rt = tokio::runtime::Builder::new_multi_thread()
            // Two workers is plenty: the work is I/O bound and every
            // connection is bounded by a semaphore.
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        Self {
            rt,
            state: Arc::new(RwLock::new(ScanState::default())),
            cancel_tx: watch::channel(false).0,
            scan_task: None,
            target_input: "127.0.0.1".to_string(),
            preset: Preset::Common,
            custom_ports: "22,80,443".to_string(),
            timeout_ms: 1000,
            concurrency: 200,
            message: None,
        }
    }

    fn build_config(&self) -> Result<ScanConfig, String> {
        let targets = targets::parse_targets(&self.target_input)?;
        let ports = match self.preset {
            Preset::Custom => ports::parse_ports(&self.custom_ports)?,
            other => other.ports().to_vec(),
        };
        Ok(ScanConfig {
            targets,
            ports,
            timeout: Duration::from_millis(self.timeout_ms.clamp(50, 60_000)),
            concurrency: self.concurrency.clamp(1, 4096),
        })
    }

    fn start(&mut self) {
        let cfg = match self.build_config() {
            Ok(c) => c,
            Err(e) => {
                self.message = Some((e, true));
                return;
            }
        };
        let total = cfg.targets.len();
        *self.state.write().unwrap() = engine::new_state(&cfg.targets);
        // Reset before subscribing so the fresh receiver starts at `false`.
        let _ = self.cancel_tx.send_replace(false);
        let cancel = self.cancel_tx.subscribe();
        self.scan_task = Some(engine::spawn(
            self.rt.handle(),
            Arc::clone(&self.state),
            cancel,
            cfg,
        ));
        self.message = Some((format!("scanning {total} hosts"), false));
    }

    fn stop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }

    fn export(&mut self, ext: &str) {
        let (path, body) = {
            let st = self.state.read().unwrap();
            if st.rows.is_empty() {
                self.message = Some(("nothing to export yet".to_string(), true));
                return;
            }
            let path = PathBuf::from(format!("results.{ext}"));
            let body = if ext == "csv" {
                to_csv(&st)
            } else {
                to_txt(&st)
            };
            (path, body)
        };
        match std::fs::write(&path, body) {
            Ok(()) => {
                let abs = std::fs::canonicalize(&path).unwrap_or(path);
                self.message = Some((format!("wrote {}", abs.display()), false));
            }
            Err(e) => self.message = Some((format!("export failed: {e}"), true)),
        }
    }

    fn controls(&mut self, ui: &mut egui::Ui) {
        let running = self.state.read().unwrap().running;

        ui.horizontal(|ui| {
            ui.strong("Targets");
            ui.add(
                egui::TextEdit::singleline(&mut self.target_input)
                    .hint_text("192.168.1.0/24   or   192.168.1.1-254   or   10.0.0.1, 10.0.0.5")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Ports");
            egui::ComboBox::from_id_salt("preset")
                .selected_text(self.preset.label())
                .show_ui(ui, |ui| {
                    for p in Preset::ALL {
                        ui.selectable_value(&mut self.preset, p, p.label());
                    }
                });
            let custom = self.preset == Preset::Custom;
            ui.add_enabled(
                custom,
                egui::TextEdit::singleline(&mut self.custom_ports)
                    .hint_text("22,80,443 or 1-1024")
                    .desired_width(180.0),
            );
            ui.separator();
            ui.label("Timeout");
            ui.add(
                egui::DragValue::new(&mut self.timeout_ms)
                    .range(50..=60_000)
                    .suffix(" ms"),
            );
            ui.label("Concurrency");
            ui.add(egui::DragValue::new(&mut self.concurrency).range(1..=4096));
        });
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!running, egui::Button::new("▶ Start"))
                .clicked()
            {
                self.start();
            }
            if ui
                .add_enabled(running, egui::Button::new("■ Stop"))
                .clicked()
            {
                self.stop();
            }
            ui.separator();
            if ui.button("Export CSV").clicked() {
                self.export("csv");
            }
            if ui.button("Export TXT").clicked() {
                self.export("txt");
            }
            if let Some((msg, is_err)) = &self.message {
                let color = if *is_err {
                    egui::Color32::from_rgb(255, 120, 120)
                } else {
                    egui::Color32::from_rgb(140, 200, 140)
                };
                ui.colored_label(color, msg);
            }
        });
    }

    fn progress(&mut self, ui: &mut egui::Ui) {
        let st = self.state.read().unwrap();
        let total = st.total();
        let done = st.done;
        let frac = if total == 0 {
            0.0
        } else {
            done as f32 / total as f32
        };
        ui.horizontal(|ui| {
            ui.add(
                egui::ProgressBar::new(frac)
                    .desired_width(260.0)
                    .text(format!("{done}/{total}")),
            );
            ui.label(format!("{:.1}s", st.elapsed().as_secs_f32()));
            ui.separator();
            ui.label(format!("alive {}", st.alive_count()));
            ui.separator();
            ui.label(format!("open ports {}", st.open_port_count()));
            ui.separator();
            let summary = if total == 0 {
                "idle".to_string()
            } else if st.running {
                "scanning…".to_string()
            } else if done < total {
                format!("stopped after {done} of {total}")
            } else {
                "finished".to_string()
            };
            ui.label(summary);
        });
    }

    fn table(&mut self, ui: &mut egui::Ui) {
        let st = self.state.read().unwrap();
        TableBuilder::new(ui)
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(70.0))
            .column(Column::exact(130.0))
            .column(Column::initial(220.0).at_least(120.0).clip(true))
            .column(Column::remainder().at_least(160.0).clip(true))
            .column(Column::exact(90.0))
            .header(22.0, |mut header| {
                for title in ["Status", "IP", "Hostname", "Open ports", "Latency"] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            // Virtualised: only the visible rows are laid out, so a /16 costs
            // no more per frame than a /28.
            .body(|body| {
                body.rows(ROW_HEIGHT, st.rows.len(), |mut row| {
                    let r = &st.rows[row.index()];
                    row.col(|ui| {
                        ui.colored_label(status_color(r.status), status_text(r.status));
                    });
                    row.col(|ui| {
                        ui.monospace(r.ip.to_string());
                    });
                    row.col(|ui| {
                        let name = r
                            .hostname
                            .as_deref()
                            .unwrap_or_else(|| if r.status == Status::Alive { "…" } else { "" });
                        ui.label(name);
                    });
                    row.col(|ui| {
                        ui.label(ports_text(&r.open_ports));
                    });
                    row.col(|ui| match r.latency_ms {
                        Some(ms) => {
                            ui.label(format!("{ms:.1} ms"));
                        }
                        None => {
                            ui.label("");
                        }
                    });
                });
            });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::top("controls").show(ui, |ui| {
            ui.add_space(4.0);
            self.controls(ui);
            ui.add_space(4.0);
        });
        egui::Panel::bottom("progress").show(ui, |ui| {
            ui.add_space(2.0);
            self.progress(ui);
            ui.add_space(2.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            self.table(ui);
        });

        if self.state.read().unwrap().running {
            // The engine mutates shared state without touching egui, so the
            // UI has to poll. 100 ms is well below what a human notices.
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
    }
}

fn status_text(s: Status) -> &'static str {
    match s {
        Status::Pending => "…",
        Status::Alive => "alive",
        Status::Dead => "dead",
    }
}

fn status_color(s: Status) -> egui::Color32 {
    match s {
        Status::Pending => egui::Color32::from_rgb(140, 140, 140),
        Status::Alive => egui::Color32::from_rgb(110, 210, 130),
        Status::Dead => egui::Color32::from_rgb(200, 110, 110),
    }
}

fn ports_text(ports: &[u16]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    if ports.len() > MAX_PORTS_SHOWN {
        let head: Vec<String> = ports[..MAX_PORTS_SHOWN]
            .iter()
            .map(u16::to_string)
            .collect();
        return format!(
            "{} (+{} more)",
            head.join(","),
            ports.len() - MAX_PORTS_SHOWN
        );
    }
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn to_csv(st: &ScanState) -> String {
    let mut out = String::from("ip,alive,hostname,open_ports,latency_ms\n");
    for r in &st.rows {
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            r.ip,
            r.status == Status::Alive,
            csv_field(r.hostname.as_deref().unwrap_or("")),
            csv_field(&ports_text(&r.open_ports)),
            r.latency_ms.map(|m| format!("{m:.2}")).unwrap_or_default(),
        ));
    }
    out
}

fn to_txt(st: &ScanState) -> String {
    let mut out = format!(
        "# rustscan-gui results: {} hosts, {} alive, {} open ports, {:.1}s\n",
        st.total(),
        st.alive_count(),
        st.open_port_count(),
        st.elapsed().as_secs_f32()
    );
    for r in &st.rows {
        out.push_str(&format!(
            "{:<16} {:<6} {:<22} {:<8} {}\n",
            r.ip,
            status_text(r.status),
            r.hostname.as_deref().unwrap_or(""),
            r.latency_ms
                .map(|m| format!("{m:.1}ms"))
                .unwrap_or_default(),
            ports_text(&r.open_ports),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::HostRow;
    use std::net::Ipv4Addr;

    fn sample() -> ScanState {
        let mut st = ScanState {
            rows: vec![
                HostRow {
                    ip: Ipv4Addr::new(127, 0, 0, 1),
                    status: Status::Alive,
                    open_ports: vec![22, 80],
                    latency_ms: Some(0.25),
                    hostname: Some("localhost".to_string()),
                },
                HostRow {
                    ip: Ipv4Addr::new(127, 0, 0, 2),
                    status: Status::Dead,
                    open_ports: vec![],
                    latency_ms: None,
                    hostname: None,
                },
            ],
            ..Default::default()
        };
        st.done = 2;
        st
    }

    #[test]
    fn csv_has_a_header_and_one_line_per_host() {
        let csv = to_csv(&sample());
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "ip,alive,hostname,open_ports,latency_ms");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], "127.0.0.1,true,localhost,\"22,80\",0.25");
    }

    #[test]
    fn csv_quotes_fields_containing_separators() {
        assert_eq!(csv_field("22,80"), "\"22,80\"");
        assert_eq!(csv_field("plain"), "plain");
    }

    #[test]
    fn txt_has_a_summary_line() {
        let txt = to_txt(&sample());
        assert!(txt.starts_with("# rustscan-gui results: 2 hosts, 1 alive, 2 open ports"));
        assert!(txt.contains("127.0.0.1"));
    }

    #[test]
    fn long_port_lists_are_summarised() {
        let ports: Vec<u16> = (1..=100).collect();
        let text = ports_text(&ports);
        assert!(text.ends_with("(+60 more)"), "{text}");
    }

    #[test]
    fn empty_port_list_renders_empty() {
        assert_eq!(ports_text(&[]), "");
    }
}
