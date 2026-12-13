//! egui front end. All scan work happens on the tokio runtime; this file only
//! reads the shared state and renders it.

use std::cmp::Ordering;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use egui_extras::{Column, TableBuilder};
use tokio::sync::watch;

use crate::engine::{self, HostRow, ScanConfig, ScanState, Status};
use crate::mac;
use crate::ports::{self, Preset};
use crate::targets;

const ROW_HEIGHT: f32 = 20.0;
/// Longest port list rendered in a cell before we summarise it. Keeps a
/// 65535-port scan from rebuilding a huge string every frame.
const MAX_PORTS_SHOWN: usize = 40;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortColumn {
    Status,
    Ip,
    Hostname,
    Ports,
    Mac,
    Vendor,
    Latency,
}

impl SortColumn {
    const ALL: [(SortColumn, &'static str); 7] = [
        (SortColumn::Status, "Status"),
        (SortColumn::Ip, "IP"),
        (SortColumn::Hostname, "Hostname"),
        (SortColumn::Ports, "Open ports"),
        (SortColumn::Mac, "MAC"),
        (SortColumn::Vendor, "Vendor"),
        (SortColumn::Latency, "Latency"),
    ];
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortDir {
    Asc,
    Desc,
}

/// What the cached display order was built from. Compared once per frame so
/// the order is rebuilt only when one of these actually moved.
#[derive(Clone, Copy, PartialEq, Eq)]
struct OrderKey {
    sort: Option<(SortColumn, SortDir)>,
    alive_only: bool,
    generation: u64,
    rows: usize,
}

/// Compare two rows by one column, in the given direction.
///
/// A missing value is pinned last *before* the direction is applied, so it
/// stays last when the column is flipped. Reversing a finished ascending
/// order would not do that, which is why direction lives in here.
pub fn compare(col: SortColumn, dir: SortDir, a: &HostRow, b: &HostRow) -> Ordering {
    let base = match col {
        SortColumn::Status => status_rank(a.status).cmp(&status_rank(b.status)),
        SortColumn::Ip => a.ip.cmp(&b.ip),
        SortColumn::Hostname => match (
            non_empty(a.hostname.as_deref()),
            non_empty(b.hostname.as_deref()),
        ) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => return Ordering::Greater,
            (Some(_), None) => return Ordering::Less,
            (Some(x), Some(y)) => x.to_lowercase().cmp(&y.to_lowercase()),
        },
        SortColumn::Ports => a
            .open_ports
            .len()
            .cmp(&b.open_ports.len())
            .then_with(|| a.open_ports.first().cmp(&b.open_ports.first())),
        SortColumn::Mac => match (a.mac, b.mac) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => return Ordering::Greater,
            (Some(_), None) => return Ordering::Less,
            // Fixed-width hex, so byte order is address order.
            (Some(x), Some(y)) => x.cmp(&y),
        },
        SortColumn::Vendor => match (non_empty(a.vendor), non_empty(b.vendor)) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => return Ordering::Greater,
            (Some(_), None) => return Ordering::Less,
            (Some(x), Some(y)) => x.to_lowercase().cmp(&y.to_lowercase()),
        },
        SortColumn::Latency => match (a.latency_ms, b.latency_ms) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => return Ordering::Greater,
            (Some(_), None) => return Ordering::Less,
            // total_cmp, not partial_cmp: a probe can never produce NaN but
            // the ordering must stay total either way.
            (Some(x), Some(y)) => x.total_cmp(&y),
        },
    };
    match dir {
        SortDir::Asc => base,
        SortDir::Desc => base.reverse(),
    }
}

/// An empty hostname carries no information, so it is treated as absent and
/// pinned last alongside rows that were never resolved.
fn non_empty(s: Option<&str>) -> Option<&str> {
    s.filter(|s| !s.is_empty())
}

/// Alive first when ascending. Pending is transient and sits in the middle:
/// it is "not yet known", not a result.
fn status_rank(s: Status) -> u8 {
    match s {
        Status::Alive => 0,
        Status::Pending => 1,
        Status::Dead => 2,
    }
}

/// The displayed row order: filter first, then sort. Never mutates the rows,
/// so the result set and the exports stay complete.
pub fn build_order(
    rows: &[HostRow],
    sort: Option<(SortColumn, SortDir)>,
    alive_only: bool,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..rows.len())
        .filter(|&i| !alive_only || rows[i].status == Status::Alive)
        .collect();
    if let Some((col, dir)) = sort {
        // Stable, so rows with equal keys keep their natural (address) order.
        order.sort_by(|&a, &b| compare(col, dir, &rows[a], &rows[b]));
    }
    order
}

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

    /// None = natural order (the sorted address order the engine produces).
    sort: Option<(SortColumn, SortDir)>,
    alive_only: bool,
    /// Indices into `ScanState::rows`, in display order. Virtualised rendering
    /// walks this instead of the rows, so the table never copies row data.
    order: Vec<usize>,
    order_key: Option<OrderKey>,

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
            sort: None,
            alive_only: false,
            order: Vec::new(),
            order_key: None,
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
            discovery_ports: ports::DISCOVERY_PORTS.to_vec(),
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
            ui.checkbox(&mut self.alive_only, "Only alive")
                .on_hover_text("Hide dead hosts. Exports still contain everything.");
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
            if st.ping_unavailable {
                ui.separator();
                ui.colored_label(
                    egui::Color32::from_rgb(220, 180, 110),
                    "ICMP unavailable — TCP-only discovery",
                )
                .on_hover_text(
                    "The ICMP socket could not be opened, usually because \
                     net.ipv4.ping_group_range excludes your group. \
                     Discovery fell back to TCP probes.",
                );
            }
        });
    }

    fn table(&mut self, ui: &mut egui::Ui) {
        // Clone the Arc so the read guard borrows a local, leaving `self`
        // free to be mutated by the header clicks below.
        let state = Arc::clone(&self.state);
        let st = state.read().unwrap();
        self.refresh_order(&st);

        let empty_msg = if st.rows.is_empty() {
            "no results yet — enter targets and press Start"
        } else {
            "no hosts match the current filter"
        };

        TableBuilder::new(ui)
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(70.0))
            .column(Column::exact(130.0))
            .column(Column::initial(190.0).at_least(110.0).clip(true))
            .column(Column::remainder().at_least(110.0).clip(true))
            .column(Column::exact(135.0))
            .column(Column::initial(170.0).at_least(100.0).clip(true))
            .column(Column::exact(90.0))
            .header(22.0, |mut header| {
                for (col, title) in SortColumn::ALL {
                    header.col(|ui| {
                        let label = header_label(title, col, self.sort);
                        if ui
                            .add(egui::Button::new(label).frame(false))
                            .on_hover_text(
                                "Click to sort, click again to reverse, a third time to clear",
                            )
                            .clicked()
                        {
                            self.toggle_sort(col);
                        }
                    });
                }
            })
            // Virtualised: only the visible rows are laid out, so a /16 costs
            // no more per frame than a /28.
            .body(|mut body| {
                if self.order.is_empty() {
                    // Keeps the sortable header visible while the filter hides
                    // everything, so the sort can still be changed.
                    body.row(ROW_HEIGHT, |mut row| {
                        row.col(|ui| {
                            ui.weak(empty_msg);
                        });
                    });
                    return;
                }
                body.rows(ROW_HEIGHT, self.order.len(), |mut row| {
                    let r = &st.rows[self.order[row.index()]];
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
                    row.col(|ui| {
                        ui.monospace(r.mac.as_ref().map(mac::text).unwrap_or_default());
                    });
                    row.col(|ui| {
                        ui.label(r.vendor.unwrap_or(""));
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

    /// Ascending, then descending, then back to natural order.
    fn toggle_sort(&mut self, col: SortColumn) {
        self.sort = next_sort(self.sort, col);
    }

    /// Rebuild the display order at most once per frame, and only when the
    /// sort key, the filter, or the results themselves moved.
    fn refresh_order(&mut self, st: &ScanState) {
        let key = OrderKey {
            sort: self.sort,
            alive_only: self.alive_only,
            generation: st.generation,
            rows: st.rows.len(),
        };
        if self.order_key == Some(key) {
            return;
        }
        self.order = build_order(&st.rows, self.sort, self.alive_only);
        self.order_key = Some(key);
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

/// Ascending, then descending, then back to natural order.
pub fn next_sort(
    current: Option<(SortColumn, SortDir)>,
    col: SortColumn,
) -> Option<(SortColumn, SortDir)> {
    match current {
        Some((c, SortDir::Asc)) if c == col => Some((col, SortDir::Desc)),
        Some((c, SortDir::Desc)) if c == col => None,
        _ => Some((col, SortDir::Asc)),
    }
}

fn header_label(title: &str, col: SortColumn, sort: Option<(SortColumn, SortDir)>) -> String {
    match sort {
        Some((c, SortDir::Asc)) if c == col => format!("{title} ▲"),
        Some((c, SortDir::Desc)) if c == col => format!("{title} ▼"),
        _ => title.to_string(),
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
    let mut out = String::from("ip,alive,hostname,open_ports,mac,vendor,latency_ms\n");
    for r in &st.rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            r.ip,
            r.status == Status::Alive,
            csv_field(r.hostname.as_deref().unwrap_or("")),
            csv_field(&ports_text(&r.open_ports)),
            r.mac.as_ref().map(mac::text).unwrap_or_default(),
            csv_field(r.vendor.unwrap_or("")),
            r.latency_ms.map(|m| format!("{m:.2}")).unwrap_or_default(),
        ));
    }
    out
}

fn to_txt(st: &ScanState) -> String {
    let mut out = format!(
        "# ipsweep results: {} hosts, {} alive, {} open ports, {:.1}s\n",
        st.total(),
        st.alive_count(),
        st.open_port_count(),
        st.elapsed().as_secs_f32()
    );
    for r in &st.rows {
        out.push_str(&format!(
            "{:<16} {:<6} {:<22} {:<18} {:<24} {:<8} {}\n",
            r.ip,
            status_text(r.status),
            r.hostname.as_deref().unwrap_or(""),
            r.mac.as_ref().map(mac::text).unwrap_or_default(),
            r.vendor.unwrap_or(""),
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
                    mac: Some([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]),
                    vendor: Some("MAGNA CARTA"),
                },
                HostRow {
                    ip: Ipv4Addr::new(127, 0, 0, 2),
                    status: Status::Dead,
                    open_ports: vec![],
                    latency_ms: None,
                    hostname: None,
                    mac: None,
                    vendor: None,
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
        assert_eq!(
            lines[0],
            "ip,alive,hostname,open_ports,mac,vendor,latency_ms"
        );
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[1],
            "127.0.0.1,true,localhost,\"22,80\",00:00:5e:00:53:01,MAGNA CARTA,0.25"
        );
    }

    #[test]
    fn exports_include_the_mac_and_vendor() {
        let st = sample();
        let csv = to_csv(&st);
        assert!(csv.contains("00:00:5e:00:53:01"), "{csv}");
        assert!(csv.contains("MAGNA CARTA"), "{csv}");
        // A host with no neighbour entry exports as empty, not as zeros.
        assert!(csv.contains("127.0.0.2,false,,,,"), "{csv}");

        let txt = to_txt(&st);
        assert!(txt.contains("00:00:5e:00:53:01"), "{txt}");
        assert!(txt.contains("MAGNA CARTA"), "{txt}");
    }

    #[test]
    fn a_vendor_name_with_a_comma_is_quoted() {
        let st = ScanState {
            rows: vec![HostRow {
                ip: Ipv4Addr::new(10, 0, 0, 1),
                status: Status::Alive,
                open_ports: vec![],
                latency_ms: None,
                hostname: None,
                mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
                vendor: Some("ACME, INC."),
            }],
            ..Default::default()
        };
        assert!(to_csv(&st).contains("\"ACME, INC.\""), "{}", to_csv(&st));
    }

    #[test]
    fn csv_quotes_fields_containing_separators() {
        assert_eq!(csv_field("22,80"), "\"22,80\"");
        assert_eq!(csv_field("plain"), "plain");
    }

    #[test]
    fn txt_has_a_summary_line() {
        let txt = to_txt(&sample());
        assert!(txt.starts_with("# ipsweep results: 2 hosts, 1 alive, 2 open ports"));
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

    // ---- sorting and filtering ----

    fn row(
        ip: [u8; 4],
        status: Status,
        ports: &[u16],
        latency: Option<f32>,
        hostname: Option<&str>,
    ) -> HostRow {
        HostRow {
            ip: Ipv4Addr::from(ip),
            status,
            open_ports: ports.to_vec(),
            latency_ms: latency,
            hostname: hostname.map(str::to_string),
            mac: None,
            vendor: None,
        }
    }

    fn mac(s: &str) -> [u8; 6] {
        crate::mac::parse_mac(s).unwrap()
    }

    fn ips(rows: &[HostRow], order: &[usize]) -> Vec<String> {
        order.iter().map(|&i| rows[i].ip.to_string()).collect()
    }

    #[test]
    fn sort_toggle_cycles_asc_desc_none() {
        let c = SortColumn::Status;
        assert_eq!(next_sort(None, c), Some((c, SortDir::Asc)));
        assert_eq!(
            next_sort(Some((c, SortDir::Asc)), c),
            Some((c, SortDir::Desc))
        );
        assert_eq!(next_sort(Some((c, SortDir::Desc)), c), None);
        // Clicking a different column starts that column ascending.
        assert_eq!(
            next_sort(Some((c, SortDir::Desc)), SortColumn::Ip),
            Some((SortColumn::Ip, SortDir::Asc))
        );
    }

    #[test]
    fn alive_sorts_before_dead() {
        let rows = vec![
            row([10, 0, 0, 1], Status::Dead, &[], None, None),
            row([10, 0, 0, 2], Status::Alive, &[22], Some(1.0), None),
            row([10, 0, 0, 3], Status::Dead, &[], None, None),
        ];
        let asc = build_order(&rows, Some((SortColumn::Status, SortDir::Asc)), false);
        assert_eq!(asc[0], 1, "alive row must come first");
        let desc = build_order(&rows, Some((SortColumn::Status, SortDir::Desc)), false);
        assert_eq!(desc[2], 1, "alive row must come last when reversed");
    }

    #[test]
    fn ip_sorts_numerically_not_lexically() {
        let rows = vec![
            row([192, 168, 1, 10], Status::Dead, &[], None, None),
            row([192, 168, 1, 9], Status::Dead, &[], None, None),
            row([192, 168, 1, 2], Status::Dead, &[], None, None),
        ];
        let asc = build_order(&rows, Some((SortColumn::Ip, SortDir::Asc)), false);
        assert_eq!(
            ips(&rows, &asc),
            ["192.168.1.2", "192.168.1.9", "192.168.1.10"],
            "a string sort would put 192.168.1.10 before 192.168.1.9"
        );
        let desc = build_order(&rows, Some((SortColumn::Ip, SortDir::Desc)), false);
        assert_eq!(
            ips(&rows, &desc),
            ["192.168.1.10", "192.168.1.9", "192.168.1.2"]
        );
    }

    #[test]
    fn missing_latency_sorts_last_in_both_directions() {
        let rows = vec![
            row([10, 0, 0, 1], Status::Dead, &[], None, None),
            row([10, 0, 0, 2], Status::Alive, &[22], Some(5.0), None),
            row([10, 0, 0, 3], Status::Alive, &[22], Some(1.0), None),
            row([10, 0, 0, 4], Status::Alive, &[22], None, None),
        ];
        for dir in [SortDir::Asc, SortDir::Desc] {
            let order = build_order(&rows, Some((SortColumn::Latency, dir)), false);
            let last = *order.last().unwrap();
            assert!(
                rows[last].latency_ms.is_none(),
                "{dir:?} put a measured latency last: {:?}",
                ips(&rows, &order)
            );
            let measured: Vec<usize> = order
                .iter()
                .copied()
                .filter(|&i| rows[i].latency_ms.is_some())
                .collect();
            assert_eq!(measured.len(), 2);
        }
        let asc = build_order(&rows, Some((SortColumn::Latency, SortDir::Asc)), false);
        assert_eq!(ips(&rows, &asc)[..2], ["10.0.0.3", "10.0.0.2"]);
        let desc = build_order(&rows, Some((SortColumn::Latency, SortDir::Desc)), false);
        assert_eq!(ips(&rows, &desc)[..2], ["10.0.0.2", "10.0.0.3"]);
    }

    #[test]
    fn hostname_is_case_insensitive_and_empty_sorts_last() {
        let rows = vec![
            row([10, 0, 0, 1], Status::Alive, &[], Some(1.0), None),
            row([10, 0, 0, 2], Status::Alive, &[], Some(1.0), Some("zeta")),
            row([10, 0, 0, 3], Status::Alive, &[], Some(1.0), Some("Alpha")),
            row([10, 0, 0, 4], Status::Alive, &[], Some(1.0), Some("")),
        ];
        let asc = build_order(&rows, Some((SortColumn::Hostname, SortDir::Asc)), false);
        assert_eq!(
            ips(&rows, &asc),
            ["10.0.0.3", "10.0.0.2", "10.0.0.1", "10.0.0.4"]
        );
        let desc = build_order(&rows, Some((SortColumn::Hostname, SortDir::Desc)), false);
        assert_eq!(
            ips(&rows, &desc)[..2],
            ["10.0.0.2", "10.0.0.3"],
            "descending must reverse the case-insensitive comparison"
        );
        let last = *desc.last().unwrap();
        assert!(
            rows[last].hostname.as_deref().is_none_or(str::is_empty),
            "an empty hostname must stay last when reversed"
        );
    }

    #[test]
    fn empty_mac_and_vendor_sort_last_in_both_directions() {
        let mut rows = vec![
            row([10, 0, 0, 1], Status::Alive, &[], Some(1.0), None),
            row([10, 0, 0, 2], Status::Alive, &[], Some(1.0), None),
            row([10, 0, 0, 3], Status::Alive, &[], Some(1.0), None),
        ];
        rows[0].mac = Some(mac("00:11:22:33:44:55"));
        rows[1].mac = Some(mac("00:00:5e:00:53:01"));
        rows[2].mac = None;
        rows[0].vendor = Some("MAGNA CARTA");
        rows[1].vendor = Some("acme");
        rows[2].vendor = None;

        for col in [SortColumn::Mac, SortColumn::Vendor] {
            for dir in [SortDir::Asc, SortDir::Desc] {
                let order = build_order(&rows, Some((col, dir)), false);
                let last = *order.last().unwrap();
                assert_eq!(last, 2, "{col:?} {dir:?} did not pin the empty row last");
            }
        }

        let asc = build_order(&rows, Some((SortColumn::Mac, SortDir::Asc)), false);
        assert_eq!(ips(&rows, &asc)[..2], ["10.0.0.2", "10.0.0.1"]);
        let desc = build_order(&rows, Some((SortColumn::Mac, SortDir::Desc)), false);
        assert_eq!(ips(&rows, &desc)[..2], ["10.0.0.1", "10.0.0.2"]);

        // Vendor is compared case-insensitively, like hostname.
        let asc = build_order(&rows, Some((SortColumn::Vendor, SortDir::Asc)), false);
        assert_eq!(ips(&rows, &asc)[..2], ["10.0.0.2", "10.0.0.1"]);
    }

    #[test]
    fn macs_sort_by_address_not_by_text() {
        let mut rows = vec![
            row([10, 0, 0, 1], Status::Alive, &[], None, None),
            row([10, 0, 0, 2], Status::Alive, &[], None, None),
        ];
        // 0x02 < 0x0a, but "02" and "0a" are one character either way, so a
        // byte compare of the fixed-width hex is the same as a numeric one.
        rows[0].mac = Some(mac("aa:bb:cc:00:00:0a"));
        rows[1].mac = Some(mac("aa:bb:cc:00:00:02"));
        let asc = build_order(&rows, Some((SortColumn::Mac, SortDir::Asc)), false);
        assert_eq!(ips(&rows, &asc), ["10.0.0.2", "10.0.0.1"]);
    }

    #[test]
    fn ports_sort_by_count_then_by_lowest() {
        let rows = vec![
            row([10, 0, 0, 1], Status::Alive, &[22, 80], Some(1.0), None),
            row([10, 0, 0, 2], Status::Alive, &[443], Some(1.0), None),
            row([10, 0, 0, 3], Status::Alive, &[1, 2], Some(1.0), None),
            row([10, 0, 0, 4], Status::Alive, &[], Some(1.0), None),
        ];
        let asc = build_order(&rows, Some((SortColumn::Ports, SortDir::Asc)), false);
        assert_eq!(
            ips(&rows, &asc),
            ["10.0.0.4", "10.0.0.2", "10.0.0.3", "10.0.0.1"],
            "count ascending, ties broken by the lowest open port"
        );
    }

    #[test]
    fn alive_only_hides_exactly_the_dead_rows() {
        let rows = vec![
            row([10, 0, 0, 1], Status::Dead, &[], None, None),
            row([10, 0, 0, 2], Status::Alive, &[22], Some(1.0), None),
            row([10, 0, 0, 3], Status::Pending, &[], None, None),
            row([10, 0, 0, 4], Status::Alive, &[80], Some(2.0), None),
        ];
        let filtered = build_order(&rows, None, true);
        assert_eq!(ips(&rows, &filtered), ["10.0.0.2", "10.0.0.4"]);
        let all = build_order(&rows, None, false);
        assert_eq!(all.len(), rows.len());
        assert_eq!(all, vec![0, 1, 2, 3], "no sort means natural row order");
    }

    #[test]
    fn filter_then_sort_compose() {
        let rows = vec![
            row([10, 0, 0, 1], Status::Dead, &[22], None, None),
            row([10, 0, 0, 2], Status::Alive, &[22], Some(9.0), None),
            row([10, 0, 0, 3], Status::Alive, &[22], None, None),
            row([10, 0, 0, 4], Status::Alive, &[22], Some(3.0), None),
        ];
        let order = build_order(&rows, Some((SortColumn::Latency, SortDir::Asc)), true);
        assert_eq!(
            ips(&rows, &order),
            ["10.0.0.4", "10.0.0.2", "10.0.0.3"],
            "dead rows stay hidden, alive rows sort by latency, unmeasured last"
        );
    }

    #[test]
    fn exports_ignore_sort_and_filter() {
        let st = ScanState {
            rows: vec![
                row([10, 0, 0, 1], Status::Dead, &[], None, None),
                row([10, 0, 0, 2], Status::Alive, &[22], Some(1.0), None),
                row([10, 0, 0, 3], Status::Dead, &[], None, None),
            ],
            ..Default::default()
        };
        // Whatever the table shows, the files keep every row.
        assert_eq!(
            build_order(&st.rows, Some((SortColumn::Ip, SortDir::Desc)), true).len(),
            1
        );
        assert_eq!(to_csv(&st).lines().count(), 4);
        assert_eq!(to_txt(&st).lines().count(), 4);
    }
}
