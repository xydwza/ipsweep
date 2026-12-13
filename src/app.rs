//! egui front end. All scan work happens on the tokio runtime; this file only
//! reads the shared state and renders it.

use std::cmp::Ordering;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use egui_extras::{Column, TableBuilder};
use tokio::sync::watch;

use crate::engine::{self, HostRow, ScanConfig, ScanState, Status};
use crate::glyphs;
use crate::mac;
use crate::netif;
use crate::ports::{self, Preset};
use crate::targets;
use crate::vendors;
use crate::wol;

const ROW_HEIGHT: f32 = 20.0;
/// Longest port list rendered in a cell before we summarise it. Keeps a
/// 65535-port scan from rebuilding a huge string every frame.
const MAX_PORTS_SHOWN: usize = 40;

/// Every non-ASCII codepoint allowed to appear in this file, and the bundled
/// face that provides it.
///
/// egui's Proportional family chain is Ubuntu-Light, NotoEmoji, emoji-icon-font;
/// its Monospace chain is Hack, Ubuntu-Light, NotoEmoji, emoji-icon-font. A
/// codepoint carried by Ubuntu-Light therefore renders in a proportional label
/// and in a monospace cell alike, which is what makes the entries below safe
/// everywhere. Anything not listed must be painted (see `glyphs`) rather than
/// typed: the sort arrows used to be U+25B2 and U+25BC, which only Hack has,
/// and they showed as tofu boxes in the header.
///
/// Verified by parsing the cmap tables of the bundled TTFs, not by trusting a
/// table in a book. `no_glyph_in_this_file_is_missing_from_the_bundled_faces`
/// holds this file to the list.
#[cfg(test)]
const SAFE_GLYPHS: &[(char, &str)] = &[
    // Ubuntu-Light, and Hack. "Still resolving" in the status column, the
    // hostname placeholder, and "scanning…".
    ('…', "Ubuntu-Light"),
    // Ubuntu-Light, and Hack. The em dash in the ICMP-unavailable warning.
    ('—', "Ubuntu-Light"),
];

/// The faces epaint_default_fonts 0.38 bundles, under the names egui knows
/// them by.
#[cfg(test)]
const BUNDLED_FACES: &[&str] = &[
    "Ubuntu-Light",
    "Hack",
    "NotoEmoji",
    "emoji-icon-font",
    "egui-icons",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum SortDir {
    Asc,
    Desc,
}

/// What the cached display order was built from. Compared once per frame so
/// the order is rebuilt only when one of these actually moved.
#[derive(Clone, PartialEq, Eq)]
struct OrderKey {
    sort: Option<(SortColumn, SortDir)>,
    alive_only: bool,
    /// The filter text, folded, so a keystroke that only changes the case of
    /// what is already there does not rebuild the order.
    search: String,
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
        SortColumn::Vendor => {
            // Only a real vendor name sorts by name. Empty, `randomized` and
            // `unknown` carry no name, so they are pinned last like any other
            // missing value.
            let cell = |r: &HostRow| vendors::cell(r.mac.as_ref(), r.vendor);
            match (
                vendors::is_name(cell(a)).then(|| cell(a)),
                vendors::is_name(cell(b)).then(|| cell(b)),
            ) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => return Ordering::Greater,
                (Some(_), None) => return Ordering::Less,
                (Some(x), Some(y)) => x.to_lowercase().cmp(&y.to_lowercase()),
            }
        }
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
    search: &str,
) -> Vec<usize> {
    let needle = search.trim().to_lowercase();
    let mut order: Vec<usize> = (0..rows.len())
        .filter(|&i| !alive_only || rows[i].status == Status::Alive)
        .filter(|&i| matches(&rows[i], &needle))
        .collect();
    if let Some((col, dir)) = sort {
        // Stable, so rows with equal keys keep their natural (address) order.
        order.sort_by(|&a, &b| compare(col, dir, &rows[a], &rows[b]));
    }
    order
}

/// Whether a row matches the search box, which filters on every field the
/// table shows: a search works without knowing which column holds the answer.
///
/// `needle` must already be trimmed and lowercased, so the fold happens once
/// per rebuild instead of once per row.
///
/// shortcut: the haystack is built per row, so a /16 with a search term costs
/// one small allocation per row per rebuild. Rebuilds happen per result batch,
/// not per frame; if it ever shows up in a profile, lowercase the fields into
/// a reusable buffer instead.
pub fn matches(r: &HostRow, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {} {}",
        r.ip,
        r.hostname.as_deref().unwrap_or(""),
        r.mac.as_ref().map(mac::text).unwrap_or_default(),
        vendors::cell(r.mac.as_ref(), r.vendor),
        status_text(r.status),
        ports_text(&r.open_ports),
    );
    haystack.to_lowercase().contains(needle)
}

/// Hosts per second so far, and the time left at that rate.
///
/// Both are `None` until at least one host has completed: a rate needs a
/// measurement, and a number invented from zero hosts would be a guess printed
/// as a fact. The elapsed time is guarded the same way, so a clock that has not
/// moved cannot divide by zero.
pub fn rate_and_eta(
    done: usize,
    total: usize,
    elapsed: Duration,
) -> (Option<f32>, Option<Duration>) {
    let secs = elapsed.as_secs_f32();
    if done == 0 || secs <= 0.0 {
        return (None, None);
    }
    let rate = done as f32 / secs;
    let left = total.saturating_sub(done) as f32;
    // `Duration::from_secs_f32` panics on a negative or non-finite value, so
    // the guard is load-bearing, not decoration.
    let eta = (rate.is_finite() && rate > 0.0).then(|| Duration::from_secs_f32(left / rate));
    (Some(rate), eta)
}

/// A remaining time a person can read at a glance. ASCII only.
fn eta_text(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// The settings that survive a restart.
///
/// Results deliberately do not: a stale table that looks live is worse than an
/// empty one, and the whole point of a scan is that its answer is current.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    pub targets: String,
    pub preset: Preset,
    pub custom_ports: String,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub alive_only: bool,
    pub sort: Option<(SortColumn, SortDir)>,
}

/// One blob rather than a key per field, so a partial write cannot leave the
/// settings disagreeing with each other.
pub const SETTINGS_KEY: &str = "settings";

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
    /// Filter text. Like the sort and the alive-only toggle it changes the
    /// table only: the exports keep every scanned host.
    search: String,
    /// The interfaces the picker offers, the default route's first. Read once
    /// at startup: an interface list does not change while a window is open,
    /// and re-reading it every frame would be pure I/O.
    ifaces: Vec<(netif::Iface, bool)>,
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

        let saved = cc
            .storage
            .and_then(|storage| eframe::get_value::<Settings>(storage, SETTINGS_KEY));

        let mut app = Self::bare(netif::local());
        match saved {
            Some(saved) => app.apply(saved),
            // First launch: the network this machine is on is almost always
            // the one wanted. This is only ever a prefill — anything already
            // typed is in the saved settings and wins. With no interfaces to
            // read, the field stays empty and `netif::local` has logged why.
            None => app.target_input = netif::default_cidr(&app.ifaces).unwrap_or_default(),
        }
        app
    }

    /// A bare application for the tests: no window, no storage, and no
    /// interface enumeration, so a test never depends on this machine's
    /// network setup.
    #[cfg(test)]
    fn new_for_test() -> Self {
        Self::bare(Vec::new())
    }

    /// An application with nothing loaded yet: no saved settings applied, no
    /// targets, and no interface list unless one is handed in.
    fn bare(ifaces: Vec<(netif::Iface, bool)>) -> Self {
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
            target_input: String::new(),
            preset: Preset::Common,
            custom_ports: "22,80,443".to_string(),
            timeout_ms: 1000,
            concurrency: 200,
            sort: None,
            alive_only: false,
            search: String::new(),
            order: Vec::new(),
            order_key: None,
            ifaces,
            message: None,
        }
    }

    /// The settings as they are now, for `save`.
    fn settings(&self) -> Settings {
        Settings {
            targets: self.target_input.clone(),
            preset: self.preset,
            custom_ports: self.custom_ports.clone(),
            timeout_ms: self.timeout_ms,
            concurrency: self.concurrency,
            alive_only: self.alive_only,
            sort: self.sort,
        }
    }

    /// Adopt saved settings.
    ///
    /// The numbers are clamped to the same ranges the widgets use: the stored
    /// file is plain text a user can edit, so it is a trust boundary like any
    /// other, and a zero timeout would otherwise mean every probe fails.
    fn apply(&mut self, saved: Settings) {
        self.target_input = saved.targets;
        self.preset = saved.preset;
        self.custom_ports = saved.custom_ports;
        self.timeout_ms = saved.timeout_ms.clamp(50, 60_000);
        self.concurrency = saved.concurrency.clamp(1, 4096);
        self.alive_only = saved.alive_only;
        self.sort = saved.sort;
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
            // A picker, not a mode: the text field stays the source of truth,
            // so choosing an interface is only a shortcut for typing its CIDR.
            let mut chosen = None;
            if !self.ifaces.is_empty() {
                egui::ComboBox::from_id_salt("iface")
                    .selected_text("interface")
                    .width(240.0)
                    .show_ui(ui, |ui| {
                        for (iface, is_default) in &self.ifaces {
                            let label = netif::picker_label(iface, *is_default);
                            if ui.selectable_label(false, label).clicked() {
                                chosen = Some(iface.cidr());
                            }
                        }
                    });
            }
            if let Some(cidr) = chosen {
                self.target_input = cidr;
            }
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
            ui.separator();
            ui.checkbox(&mut self.alive_only, "Only alive")
                .on_hover_text("Hide dead hosts. Exports still contain everything.");
            ui.separator();
            ui.label("Search");
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("ip, name, mac, vendor, port")
                    .desired_width(200.0),
            )
            .on_hover_text(
                "Filter the table by substring, case-insensitively, across every \
                 column. Like the sort and the alive-only toggle it changes the \
                 table only: the exports keep every scanned host.",
            );
            if !self.search.is_empty() && ui.button("Clear").clicked() {
                self.search.clear();
            }
        });
        ui.horizontal(|ui| {
            if glyphs::icon_button(ui, !running, glyphs::Icon::Play, "Start").clicked() {
                self.start();
            }
            if glyphs::icon_button(ui, running, glyphs::Icon::Cross, "Stop").clicked() {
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
            let (rate, eta) = rate_and_eta(done, total, st.elapsed());
            if let Some(rate) = rate {
                ui.separator();
                ui.label(format!("{rate:.1}/s"));
            }
            // An estimate is only shown while there is something left to
            // estimate; a "0s left" on a finished scan is noise.
            if st.running
                && let Some(eta) = eta
            {
                ui.separator();
                ui.label(format!("{} left", eta_text(eta)));
            }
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
        // Cloned for the row menu, which cannot borrow `ui` from inside the
        // table body. A `Context` is an `Arc` handle, not a copy of anything.
        let ctx = ui.ctx().clone();
        // Collected rather than acted on: the row closure already borrows
        // `self.order`, and the actions need `self` mutably.
        let mut pending: Option<(RowAction, HostRow)> = None;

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
                        let clicked = ui
                            .add(egui::Button::new(title).frame(false))
                            .on_hover_text(
                                "Click to sort, click again to reverse, a third time to clear",
                            )
                            .clicked();
                        // Painted, not appended to the title: the title's
                        // baseline is the same sorted or not.
                        if let Some(up) = marker_direction(col, self.sort) {
                            glyphs::marker(ui, up);
                        }
                        if clicked {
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
                        ui.label(vendors::cell(r.mac.as_ref(), r.vendor));
                    });
                    row.col(|ui| match r.latency_ms {
                        Some(ms) => {
                            ui.label(format!("{ms:.1} ms"));
                        }
                        None => {
                            ui.label("");
                        }
                    });
                    if let Some(action) = row_menu(&row.response(), r) {
                        pending = Some((action, r.clone()));
                    }
                });
            });

        if let Some((action, row)) = pending {
            self.apply_row_action(&ctx, action, &row);
        }
    }

    /// Do what the row's context menu asked for.
    fn apply_row_action(&mut self, ctx: &egui::Context, action: RowAction, row: &HostRow) {
        match action {
            RowAction::CopyIp => ctx.copy_text(row.ip.to_string()),
            RowAction::CopyMac => {
                if let Some(text) = row.mac.as_ref().map(mac::text) {
                    ctx.copy_text(text);
                }
            }
            RowAction::CopyHostname => {
                if let Some(name) = non_empty(row.hostname.as_deref()) {
                    ctx.copy_text(name.to_string());
                }
            }
            RowAction::OpenInBrowser => self.open_in_browser(row.ip),
            RowAction::WakeOnLan => self.wake(row),
            RowAction::ScanOnly => {
                self.target_input = row.ip.to_string();
                self.message = Some((format!("targets set to {}", row.ip), false));
            }
        }
    }

    /// Hand `http://<ip>` to the desktop's opener.
    ///
    /// No dependency for this: `xdg-open` is the convention on Linux, and
    /// starting a browser is not something a scanner should be clever about.
    /// Its output is discarded so a missing browser cannot scribble on the
    /// terminal.
    fn open_in_browser(&mut self, ip: Ipv4Addr) {
        let url = format!("http://{ip}");
        let spawned = std::process::Command::new("xdg-open")
            .arg(&url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        self.message = match spawned {
            Ok(_) => Some((format!("opened {url}"), false)),
            Err(e) => Some((format!("could not open {url}: {e}"), true)),
        };
    }

    /// Wake a host with the magic packet.
    fn wake(&mut self, row: &HostRow) {
        let Some(mac) = row.mac.as_ref() else {
            return;
        };
        self.message = match wol::send(mac, row.ip) {
            Ok(()) => Some((
                format!("sent the magic packet to {}", mac::text(mac)),
                false,
            )),
            Err(e) => Some((format!("Wake-on-LAN failed: {e}"), true)),
        };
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
            search: self.search.trim().to_lowercase(),
            generation: st.generation,
            rows: st.rows.len(),
        };
        if self.order_key.as_ref() == Some(&key) {
            return;
        }
        self.order = build_order(&st.rows, self.sort, self.alive_only, &self.search);
        self.order_key = Some(key);
    }
}

/// How often the settings are written out, and so how often a frame is
/// scheduled while the window is idle.
///
/// eframe's own default is 30 s; naming it here is what lets the keep-alive
/// repaint and the auto-save agree on one number.
const AUTO_SAVE_INTERVAL: Duration = Duration::from_secs(30);

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frame(ui);
    }

    /// How often eframe writes the settings out.
    ///
    /// Overridden rather than left at eframe's own default so that `frame` can
    /// schedule its keep-alive repaint from the same number, instead of a
    /// second copy of it drifting away.
    fn auto_save_interval(&self) -> Duration {
        AUTO_SAVE_INTERVAL
    }

    /// Called by eframe periodically and on the way out. Only the settings:
    /// see `Settings` for why the results are not kept.
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, SETTINGS_KEY, &self.settings());
    }
}

impl App {
    /// One whole frame, minus the `eframe::Frame` this does not need.
    ///
    /// Split out so the tests can draw a full frame — controls, progress and
    /// table — in a headless egui context.
    fn frame(&mut self, ui: &mut egui::Ui) {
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
        } else {
            // An idle window still needs a frame now and then, or the settings
            // never reach the disk: eframe's `maybe_autosave` is called from
            // inside a frame, and egui paints nothing while nothing is
            // happening. Without this the save only ever happens on a clean
            // close, so a killed process or a session that ends loses the
            // settings. One frame per interval costs nothing.
            ui.ctx()
                .request_repaint_after(eframe::App::auto_save_interval(self));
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

/// What a result row's context menu can do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowAction {
    CopyIp,
    CopyMac,
    CopyHostname,
    OpenInBrowser,
    WakeOnLan,
    ScanOnly,
}

/// The right-click menu on a result row.
///
/// An entry whose data is missing is disabled, not hidden: the menu keeps the
/// same shape every time, so a user can see that Wake-on-LAN exists and why it
/// is not available on this row, instead of wondering where it went.
fn row_menu(response: &egui::Response, r: &HostRow) -> Option<RowAction> {
    let mut action = None;
    let has_mac = r.mac.is_some();
    let has_name = non_empty(r.hostname.as_deref()).is_some();
    response.context_menu(|ui| {
        if ui.button("Copy IP").clicked() {
            action = Some(RowAction::CopyIp);
            ui.close();
        }
        if ui
            .add_enabled(has_mac, egui::Button::new("Copy MAC"))
            .clicked()
        {
            action = Some(RowAction::CopyMac);
            ui.close();
        }
        if ui
            .add_enabled(has_name, egui::Button::new("Copy hostname"))
            .clicked()
        {
            action = Some(RowAction::CopyHostname);
            ui.close();
        }
        if ui.button("Open in browser").clicked() {
            action = Some(RowAction::OpenInBrowser);
            ui.close();
        }
        if ui
            .add_enabled(has_mac, egui::Button::new("Wake-on-LAN"))
            .on_hover_text(
                "Send the magic packet to 255.255.255.255:9 and to the host. \
                 Needs a MAC, and the host has to be configured to wake.",
            )
            .clicked()
        {
            action = Some(RowAction::WakeOnLan);
            ui.close();
        }
        ui.separator();
        if ui.button("Scan only this host").clicked() {
            action = Some(RowAction::ScanOnly);
            ui.close();
        }
    });
    action
}

/// Which way the sort marker on `col` points, if it is the active column.
fn marker_direction(col: SortColumn, sort: Option<(SortColumn, SortDir)>) -> Option<bool> {
    match sort {
        Some((c, SortDir::Asc)) if c == col => Some(true),
        Some((c, SortDir::Desc)) if c == col => Some(false),
        _ => None,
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
            csv_field(vendors::cell(r.mac.as_ref(), r.vendor)),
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
            vendors::cell(r.mac.as_ref(), r.vendor),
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

    // ---- the table renders ----

    /// Draw the real table, in a real egui context, over real rows.
    ///
    /// The row body is where the virtualised table, the context menu and the
    /// painted sort marker meet, and egui_extras asserts on the order things
    /// are called in. A headless context catches that class of bug without a
    /// window: this test failed the first time the row menu was added, because
    /// `row.response()` was read before the first `row.col`.
    #[test]
    fn the_table_draws_without_panicking() {
        let ctx = egui::Context::default();
        let mut app = App::new_for_test();
        *app.state.write().unwrap() = sample();

        // Sorted, so the header paints a marker as well as the rows drawing.
        app.sort = Some((SortColumn::Ip, SortDir::Asc));
        // A filter that keeps one of the two rows, so both the empty-message
        // path and the row path are exercised.
        for search in ["", "localhost", "no-such-host"] {
            app.search = search.to_string();
            // Two frames: the first lays the table out, the second reads the
            // state the first frame stored.
            for _ in 0..2 {
                let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.table(ui));
                // No GPU here, so the font atlas the pass produced is dropped
                // deliberately rather than handed to a renderer.
                out.textures_delta.clear();
            }
            // The table is a view: the rows are untouched by drawing them.
            assert_eq!(app.state.read().unwrap().rows.len(), 2, "{search:?}");
        }
    }

    /// A whole frame, not just the table: the controls, the interface picker
    /// and the progress bar all draw over a real state, with a scan marked
    /// running so the rate and the ETA are on the same path.
    #[test]
    fn a_whole_frame_draws_without_panicking() {
        let ctx = egui::Context::default();
        let mut app = App::new_for_test();
        app.ifaces = vec![
            (
                crate::netif::Iface {
                    name: "wlan0".to_string(),
                    addr: "192.168.1.11".parse().unwrap(),
                    prefix: 24,
                },
                true,
            ),
            (
                crate::netif::Iface {
                    name: "br-iot".to_string(),
                    addr: "192.168.14.10".parse().unwrap(),
                    prefix: 24,
                },
                false,
            ),
        ];
        app.target_input = "192.168.1.0/24".to_string();
        {
            let mut st = app.state.write().unwrap();
            *st = sample();
            st.running = true;
            st.started = Some(std::time::Instant::now() - Duration::from_secs(2));
        }
        for _ in 0..3 {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.frame(ui));
            out.textures_delta.clear();
        }
        // Drawing is a read: the scan state must be exactly as it was left.
        let st = app.state.read().unwrap();
        assert_eq!(st.rows.len(), 2);
        assert!(st.running);
    }

    /// The green has to reach the screen, not just sit in a helper: this walks
    /// the frame's own shapes and looks for the fill the Start button painted.
    ///
    /// It is also the end-to-end check on the disabled case. A scan is running
    /// when the Start button is disabled, and a green play triangle there would
    /// read as pressable.
    #[test]
    fn the_start_button_paints_green_and_the_stop_button_never_does() {
        let ctx = egui::Context::default();
        let mut app = App::new_for_test();
        // A headless context has no window, and egui clips a panel to the
        // screen it is given: without a screen rect the controls row is clipped
        // away and the buttons are never drawn at all.
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1100.0, 720.0),
            )),
            ..Default::default()
        };
        // egui learns a panel's height from the frame before, so the very first
        // pass clips the controls row away and draws nothing in it. One frame
        // settles the layout; the assertions run after that.
        let settle = |ctx: &egui::Context, app: &mut App| {
            let mut out = ctx.run_ui(input(), |ui| app.frame(ui));
            out.textures_delta.clear();
        };
        // Either green: a headless context has no system theme to follow, so
        // which of the two applies is not this test's business. That the icon
        // is green at all is.
        let is_green =
            |c: egui::Color32| c == glyphs::PLAY_GREEN_DARK || c == glyphs::PLAY_GREEN_LIGHT;
        let green = |out: &egui::FullOutput| {
            out.shapes.iter().any(|clipped| match &clipped.shape {
                egui::Shape::Path(p) => is_green(p.fill),
                _ => false,
            })
        };

        // Idle: Start is enabled, so its play triangle is green.
        settle(&ctx, &mut app);
        for _ in 0..3 {
            let mut out = ctx.run_ui(input(), |ui| app.frame(ui));
            out.textures_delta.clear();
            assert!(green(&out), "the enabled Start button painted no green");
        }

        // Scanning: Start is disabled and greys out, and Stop is never green.
        app.state.write().unwrap().running = true;
        for _ in 0..3 {
            let mut out = ctx.run_ui(input(), |ui| app.frame(ui));
            out.textures_delta.clear();
            assert!(
                !green(&out),
                "a disabled Start button painted the green anyway"
            );
        }
    }

    /// The same, with nothing scanned yet: the empty message is its own path.
    #[test]
    fn the_table_draws_when_there_are_no_rows() {
        let ctx = egui::Context::default();
        let mut app = App::new_for_test();
        for _ in 0..2 {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.table(ui));
            out.textures_delta.clear();
        }
    }

    // ---- the keep-alive frame, and the settings path ----

    /// The bug this pins: eframe's auto-save is called from inside a frame,
    /// and egui stops painting a window nobody is touching. Without a
    /// scheduled repaint an idle window never reaches the save path, so the
    /// settings only ever reached the disk on a clean close — and a killed
    /// process, or a session that ends, lost them.
    ///
    /// `repaint_delay` is what the integration reads to decide when to wake
    /// up, so it is the observable part of this.
    #[test]
    fn an_idle_window_still_asks_for_a_frame_often_enough_to_auto_save() {
        let ctx = egui::Context::default();
        let mut app = App::new_for_test();
        // Nothing running: the idle case, which is the one that was broken.
        assert!(!app.state.read().unwrap().running);

        // The first frames of a fresh context repaint for their own reasons
        // (the font atlas, the first layout), so the delay is only settled
        // once the window has gone idle — which is the case that was broken.
        let mut delay = Duration::ZERO;
        for _ in 0..3 {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.frame(ui));
            out.textures_delta.clear();
            delay = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        }
        assert!(
            delay <= eframe::App::auto_save_interval(&app),
            "an idle window asked for its next frame in {delay:?}, which is \
             longer than the auto-save interval; the settings would not be \
             written until the window was closed"
        );
    }

    /// While a scan runs the poll is the faster of the two, so the table keeps
    /// updating and the save still lands.
    #[test]
    fn a_running_scan_asks_for_frames_faster_than_the_auto_save() {
        let ctx = egui::Context::default();
        let mut app = App::new_for_test();
        app.state.write().unwrap().running = true;

        let mut delay = Duration::ZERO;
        for _ in 0..3 {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| app.frame(ui));
            out.textures_delta.clear();
            delay = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        }
        assert!(
            delay < Duration::from_millis(500),
            "a running scan must keep polling, but asked for {delay:?}"
        );
    }

    /// The interval is one number in one place, so the repaint and the save
    /// cannot drift apart.
    #[test]
    fn the_auto_save_interval_is_the_documented_thirty_seconds() {
        let app = App::new_for_test();
        assert_eq!(eframe::App::auto_save_interval(&app), AUTO_SAVE_INTERVAL);
        assert_eq!(AUTO_SAVE_INTERVAL, Duration::from_secs(30));
    }

    /// The README names the settings file, and eframe derives that directory
    /// from the app id: `storage_dir(app_id)`, lowercased. So the documented
    /// path is a function of `APP_ID`, and a change to either half would move
    /// the file without the documentation noticing. Building the path here and
    /// looking for it in the README is what stops the two drifting apart — the
    /// README had already named a directory eframe never uses.
    #[test]
    fn the_documented_settings_path_is_derived_from_the_app_id() {
        assert_eq!(crate::APP_ID, "id.devzone.ipsweep");
        // eframe lowercases the app id to make the directory name.
        let dir = crate::APP_ID.to_lowercase();
        assert_eq!(dir, "id.devzone.ipsweep");
        let documented = format!("~/.local/share/{dir}/app.ron");
        assert_eq!(documented, "~/.local/share/id.devzone.ipsweep/app.ron");

        let readme = include_str!("../README.md");
        assert!(
            readme.contains(&documented),
            "README.md does not document {documented}"
        );
        // And the directory it used to name, which eframe never creates.
        assert!(
            !readme.contains("~/.local/share/ipsweep/app.ron"),
            "README.md names a settings directory eframe does not use"
        );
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

    // ---- the search box ----

    /// A small table with one distinctive value in each column, so a match can
    /// only come from the field under test.
    fn searchable() -> Vec<HostRow> {
        let mut wifi = row(
            [10, 0, 0, 5],
            Status::Alive,
            &[22, 80],
            Some(1.5),
            Some("nas-box"),
        );
        wifi.mac = Some(mac("00:00:5e:00:53:01"));
        wifi.vendor = Some("MAGNA CARTA");
        let mut dead = row([10, 0, 0, 6], Status::Dead, &[], None, None);
        dead.mac = Some(mac("4a:e6:eb:60:51:02"));
        dead.vendor = None;
        let printer = row(
            [192, 168, 7, 20],
            Status::Alive,
            &[9100],
            Some(4.0),
            Some("printer-hall"),
        );
        vec![wifi, dead, printer]
    }

    fn found(rows: &[HostRow], search: &str) -> Vec<String> {
        let order = build_order(rows, None, false, search);
        ips(rows, &order)
    }

    #[test]
    fn an_empty_search_matches_every_row() {
        let rows = searchable();
        assert_eq!(found(&rows, ""), ["10.0.0.5", "10.0.0.6", "192.168.7.20"]);
        // Whitespace alone is not a search term either.
        assert_eq!(found(&rows, "   ").len(), 3);
    }

    #[test]
    fn the_search_matches_each_column() {
        let rows = searchable();
        // ip
        assert_eq!(found(&rows, "192.168.7"), ["192.168.7.20"]);
        // hostname
        assert_eq!(found(&rows, "nas-box"), ["10.0.0.5"]);
        // mac
        assert_eq!(found(&rows, "4a:e6:eb"), ["10.0.0.6"]);
        // vendor, both a real name and the two no-name cases
        assert_eq!(found(&rows, "magna"), ["10.0.0.5"]);
        assert_eq!(found(&rows, "randomized"), ["10.0.0.6"]);
        // an open port
        assert_eq!(found(&rows, "9100"), ["192.168.7.20"]);
        // status
        assert_eq!(found(&rows, "dead"), ["10.0.0.6"]);
    }

    #[test]
    fn the_search_is_case_insensitive_both_ways() {
        let rows = searchable();
        assert_eq!(found(&rows, "NAS-BOX"), ["10.0.0.5"]);
        assert_eq!(found(&rows, "Nas-Box"), ["10.0.0.5"]);
        assert_eq!(found(&rows, "MAGNA CARTA"), ["10.0.0.5"]);
        assert_eq!(found(&rows, "magna carta"), ["10.0.0.5"]);
    }

    #[test]
    fn a_search_matching_nothing_returns_no_rows() {
        let rows = searchable();
        assert!(found(&rows, "no-such-host").is_empty());
    }

    #[test]
    fn the_search_composes_with_alive_only() {
        let rows = searchable();
        // "10.0.0" covers an alive and a dead host.
        assert_eq!(found(&rows, "10.0.0").len(), 2);
        let order = build_order(&rows, None, true, "10.0.0");
        assert_eq!(
            ips(&rows, &order),
            ["10.0.0.5"],
            "the dead match must still be hidden"
        );
    }

    #[test]
    fn the_search_composes_with_the_sort() {
        let rows = searchable();
        let asc = build_order(&rows, Some((SortColumn::Ip, SortDir::Asc)), false, "10.0.0");
        assert_eq!(ips(&rows, &asc), ["10.0.0.5", "10.0.0.6"]);
        let desc = build_order(
            &rows,
            Some((SortColumn::Ip, SortDir::Desc)),
            false,
            "10.0.0",
        );
        assert_eq!(ips(&rows, &desc), ["10.0.0.6", "10.0.0.5"]);
        // A search that leaves one row leaves the sort with nothing to do.
        let one = build_order(&rows, Some((SortColumn::Ip, SortDir::Desc)), false, "9100");
        assert_eq!(ips(&rows, &one), ["192.168.7.20"]);
    }

    /// The table is a view. The exports are the record, and a filter must not
    /// touch them.
    #[test]
    fn the_search_does_not_change_the_exports() {
        let rows = searchable();
        let mut st = ScanState {
            rows: rows.clone(),
            ..Default::default()
        };
        st.done = rows.len();
        let before_csv = to_csv(&st);
        let before_txt = to_txt(&st);

        // Whatever the user filters by, the exports are over every row.
        for search in ["", "9100", "no-such-host", "magna"] {
            let _ = build_order(&rows, Some((SortColumn::Ip, SortDir::Desc)), true, search);
            assert_eq!(to_csv(&st), before_csv, "search={search:?}");
            assert_eq!(to_txt(&st), before_txt, "search={search:?}");
        }
        assert_eq!(to_csv(&st).lines().count(), 1 + rows.len());
    }

    // ---- rate and ETA ----

    #[test]
    fn the_rate_needs_a_completed_host_and_a_clock_that_moved() {
        // Nothing done yet: no measurement, so no number to invent.
        assert_eq!(rate_and_eta(0, 10, Duration::from_secs(5)), (None, None));
        // A clock that has not moved would divide by zero.
        assert_eq!(rate_and_eta(5, 10, Duration::ZERO), (None, None));
    }

    #[test]
    fn the_rate_is_hosts_per_second_so_far() {
        let (rate, _) = rate_and_eta(50, 100, Duration::from_secs(10));
        assert_eq!(rate, Some(5.0));
        let (rate, _) = rate_and_eta(1, 100, Duration::from_millis(500));
        assert_eq!(rate, Some(2.0));
    }

    #[test]
    fn the_eta_is_the_remaining_work_at_that_rate() {
        // 5 hosts/s, 50 left, so ten seconds.
        let (_, eta) = rate_and_eta(50, 100, Duration::from_secs(10));
        assert_eq!(eta, Some(Duration::from_secs(10)));
        // 2 hosts/s, 98 left, so 49 seconds.
        let (_, eta) = rate_and_eta(2, 100, Duration::from_secs(1));
        assert_eq!(eta, Some(Duration::from_secs(49)));
    }

    #[test]
    fn a_finished_scan_has_no_time_left() {
        let (rate, eta) = rate_and_eta(100, 100, Duration::from_secs(10));
        assert_eq!(rate, Some(10.0));
        assert_eq!(eta, Some(Duration::ZERO));
    }

    /// More completed than planned happens when targets are rescanned mid-run.
    /// The subtraction must saturate rather than underflow.
    #[test]
    fn more_done_than_total_does_not_underflow() {
        let (_, eta) = rate_and_eta(120, 100, Duration::from_secs(10));
        assert_eq!(eta, Some(Duration::ZERO));
    }

    #[test]
    fn the_eta_text_is_readable_and_ascii() {
        assert_eq!(eta_text(Duration::from_secs(0)), "0s");
        assert_eq!(eta_text(Duration::from_secs(59)), "59s");
        assert_eq!(eta_text(Duration::from_secs(60)), "1m00s");
        assert_eq!(eta_text(Duration::from_secs(3599)), "59m59s");
        assert_eq!(eta_text(Duration::from_secs(3600)), "1h00m");
        assert_eq!(eta_text(Duration::from_secs(7380)), "2h03m");
        for secs in [0, 5, 59, 60, 3599, 3600, 86_400] {
            assert!(eta_text(Duration::from_secs(secs)).is_ascii(), "{secs}");
        }
    }

    // ---- persisted settings ----

    /// A stand-in for eframe's file-backed storage, so a test exercises the
    /// same `set_value`/`get_value` pair the application uses without writing
    /// to the user's home directory.
    #[derive(Default)]
    struct FakeStorage(std::collections::HashMap<String, String>);

    impl eframe::Storage for FakeStorage {
        fn get_string(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
        fn set_string(&mut self, key: &str, value: String) {
            self.0.insert(key.to_string(), value);
        }
        fn remove_string(&mut self, key: &str) {
            self.0.remove(key);
        }
        fn flush(&mut self) {}
    }

    /// Save, then load the way a restart does: the settings come back whole.
    #[test]
    fn settings_survive_a_save_and_a_load() {
        let settings = Settings {
            targets: "192.168.1.0/24, 10.0.0.1".to_string(),
            preset: Preset::Custom,
            custom_ports: "22, 8080, 9100".to_string(),
            timeout_ms: 750,
            concurrency: 512,
            alive_only: true,
            sort: Some((SortColumn::Vendor, SortDir::Desc)),
        };
        let mut storage = FakeStorage::default();
        eframe::set_value(&mut storage, SETTINGS_KEY, &settings);
        let back: Settings = eframe::get_value(&storage, SETTINGS_KEY).unwrap();
        assert_eq!(back, settings);
    }

    #[test]
    fn every_sort_column_and_direction_survives_a_save_and_a_load() {
        let mut storage = FakeStorage::default();
        for (col, title) in SortColumn::ALL {
            for dir in [SortDir::Asc, SortDir::Desc] {
                let settings = Settings {
                    targets: String::new(),
                    preset: Preset::Common,
                    custom_ports: String::new(),
                    timeout_ms: 1000,
                    concurrency: 200,
                    alive_only: false,
                    sort: Some((col, dir)),
                };
                eframe::set_value(&mut storage, SETTINGS_KEY, &settings);
                let back: Settings = eframe::get_value(&storage, SETTINGS_KEY).unwrap();
                assert_eq!(back.sort, Some((col, dir)), "{title} {dir:?}");
            }
        }
        // Unsorted is a real state and has to survive too.
        let settings = Settings {
            targets: String::new(),
            preset: Preset::Common,
            custom_ports: String::new(),
            timeout_ms: 1000,
            concurrency: 200,
            alive_only: false,
            sort: None,
        };
        eframe::set_value(&mut storage, SETTINGS_KEY, &settings);
        let back: Settings = eframe::get_value(&storage, SETTINGS_KEY).unwrap();
        assert_eq!(back.sort, None);
    }

    /// Nothing stored is not an error, it is a first launch.
    #[test]
    fn an_empty_storage_loads_no_settings() {
        let storage = FakeStorage::default();
        assert_eq!(eframe::get_value::<Settings>(&storage, SETTINGS_KEY), None);
    }

    /// The settings file is plain text a user can edit, so `apply` is a trust
    /// boundary: a zero timeout would make every probe fail.
    #[test]
    fn a_hand_edited_settings_file_is_clamped() {
        let mut app = App::new_for_test();
        app.apply(Settings {
            targets: "10.0.0.0/24".to_string(),
            preset: Preset::Top1000,
            custom_ports: "1-1024".to_string(),
            timeout_ms: 0,
            concurrency: 0,
            alive_only: true,
            sort: Some((SortColumn::Ports, SortDir::Asc)),
        });
        assert_eq!(app.target_input, "10.0.0.0/24");
        assert_eq!(app.preset, Preset::Top1000);
        assert!(app.timeout_ms >= 50, "timeout was {}", app.timeout_ms);
        assert!(app.concurrency >= 1, "concurrency was {}", app.concurrency);
        assert!(app.alive_only);
        assert_eq!(app.sort, Some((SortColumn::Ports, SortDir::Asc)));

        // And the absurd end is clamped too.
        app.apply(Settings {
            targets: String::new(),
            preset: Preset::Common,
            custom_ports: String::new(),
            timeout_ms: u64::MAX,
            concurrency: usize::MAX,
            alive_only: false,
            sort: None,
        });
        assert!(app.timeout_ms <= 60_000, "timeout was {}", app.timeout_ms);
        assert!(
            app.concurrency <= 4096,
            "concurrency was {}",
            app.concurrency
        );
    }

    /// What `save` writes is what `new` would read back, so a restart keeps the
    /// user's setup. The results are deliberately not in there.
    #[test]
    fn what_is_saved_is_what_is_restored() {
        let mut app = App::new_for_test();
        app.target_input = "172.16.0.0/12".to_string();
        app.preset = Preset::Custom;
        app.custom_ports = "8000-8010".to_string();
        app.timeout_ms = 2500;
        app.concurrency = 64;
        app.alive_only = true;
        app.sort = Some((SortColumn::Hostname, SortDir::Asc));

        let saved = app.settings();
        let mut restored = App::new_for_test();
        restored.apply(saved.clone());
        assert_eq!(restored.settings(), saved);
    }

    #[test]
    fn only_the_sorted_column_carries_a_marker_and_it_follows_the_direction() {
        for (col, title) in SortColumn::ALL {
            assert_eq!(marker_direction(col, None), None, "{title} unsorted");
            assert_eq!(
                marker_direction(col, Some((col, SortDir::Asc))),
                Some(true),
                "{title} ascending points up"
            );
            assert_eq!(
                marker_direction(col, Some((col, SortDir::Desc))),
                Some(false),
                "{title} descending points down"
            );
            // Every other column stays bare.
            for (other, other_title) in SortColumn::ALL {
                if other != col {
                    assert_eq!(
                        marker_direction(other, Some((col, SortDir::Asc))),
                        None,
                        "{other_title} must not be marked when {title} is sorted"
                    );
                }
            }
        }
    }

    // ---- glyph coverage ----

    /// The regression test for the tofu boxes. A character that no bundled
    /// face carries is drawn as a box, so nothing outside `SAFE_GLYPHS` may
    /// appear in this file. The scan covers the whole source, comments
    /// included, which is stricter than the UI strings alone.
    #[test]
    fn no_glyph_in_this_file_is_missing_from_the_bundled_faces() {
        let mut offenders: Vec<char> = include_str!("app.rs")
            .chars()
            .filter(|c| !c.is_ascii())
            .collect();
        offenders.sort_unstable();
        offenders.dedup();
        for c in offenders {
            assert!(
                SAFE_GLYPHS.iter().any(|&(k, _)| k == c),
                "U+{:04X} {c:?} is not in SAFE_GLYPHS: either paint it with \
                 glyphs::paint, or add it with the face that covers it",
                c as u32
            );
        }
    }

    /// Each entry has to name a face that actually ships, so the list cannot
    /// claim coverage from a font that is not there. Whether the entry also
    /// carries a prose comment is a matter for the reader, not the compiler.
    #[test]
    fn every_safe_glyph_names_a_bundled_face() {
        assert!(
            !SAFE_GLYPHS.is_empty(),
            "an empty allow-list would pass the coverage test trivially"
        );
        for &(c, face) in SAFE_GLYPHS {
            assert!(
                BUNDLED_FACES.contains(&face),
                "U+{:04X} claims {face:?}, which is not a bundled face",
                c as u32
            );
        }
    }

    /// The characters that were replaced must stay replaced: each one is in
    /// Hack alone (or nowhere), so it would be a box in a proportional label.
    /// Built from code points, so this test's own source stays ASCII and the
    /// coverage scan above does not trip over it.
    #[test]
    fn the_tofu_prone_characters_are_gone() {
        let src = include_str!("app.rs");
        for cp in [0x25B2u32, 0x25BC, 0x25A0, 0x2715] {
            let c = char::from_u32(cp).unwrap();
            assert!(
                !src.contains(c),
                "U+{cp:04X} {c:?} is back in app.rs; the sort marker and the Stop \
                 cross are painted by glyphs now"
            );
        }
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
        let asc = build_order(&rows, Some((SortColumn::Status, SortDir::Asc)), false, "");
        assert_eq!(asc[0], 1, "alive row must come first");
        let desc = build_order(&rows, Some((SortColumn::Status, SortDir::Desc)), false, "");
        assert_eq!(desc[2], 1, "alive row must come last when reversed");
    }

    #[test]
    fn ip_sorts_numerically_not_lexically() {
        let rows = vec![
            row([192, 168, 1, 10], Status::Dead, &[], None, None),
            row([192, 168, 1, 9], Status::Dead, &[], None, None),
            row([192, 168, 1, 2], Status::Dead, &[], None, None),
        ];
        let asc = build_order(&rows, Some((SortColumn::Ip, SortDir::Asc)), false, "");
        assert_eq!(
            ips(&rows, &asc),
            ["192.168.1.2", "192.168.1.9", "192.168.1.10"],
            "a string sort would put 192.168.1.10 before 192.168.1.9"
        );
        let desc = build_order(&rows, Some((SortColumn::Ip, SortDir::Desc)), false, "");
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
            let order = build_order(&rows, Some((SortColumn::Latency, dir)), false, "");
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
        let asc = build_order(&rows, Some((SortColumn::Latency, SortDir::Asc)), false, "");
        assert_eq!(ips(&rows, &asc)[..2], ["10.0.0.3", "10.0.0.2"]);
        let desc = build_order(&rows, Some((SortColumn::Latency, SortDir::Desc)), false, "");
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
        let asc = build_order(&rows, Some((SortColumn::Hostname, SortDir::Asc)), false, "");
        assert_eq!(
            ips(&rows, &asc),
            ["10.0.0.3", "10.0.0.2", "10.0.0.1", "10.0.0.4"]
        );
        let desc = build_order(
            &rows,
            Some((SortColumn::Hostname, SortDir::Desc)),
            false,
            "",
        );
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
                let order = build_order(&rows, Some((col, dir)), false, "");
                let last = *order.last().unwrap();
                assert_eq!(last, 2, "{col:?} {dir:?} did not pin the empty row last");
            }
        }

        let asc = build_order(&rows, Some((SortColumn::Mac, SortDir::Asc)), false, "");
        assert_eq!(ips(&rows, &asc)[..2], ["10.0.0.2", "10.0.0.1"]);
        let desc = build_order(&rows, Some((SortColumn::Mac, SortDir::Desc)), false, "");
        assert_eq!(ips(&rows, &desc)[..2], ["10.0.0.1", "10.0.0.2"]);

        // Vendor is compared case-insensitively, like hostname.
        let asc = build_order(&rows, Some((SortColumn::Vendor, SortDir::Asc)), false, "");
        assert_eq!(ips(&rows, &asc)[..2], ["10.0.0.2", "10.0.0.1"]);
    }

    /// The Vendor column's three no-name values carry no name, so they sort
    /// last exactly like an empty cell: only a real vendor name is ordered.
    #[test]
    fn vendor_no_name_values_sort_last_in_both_directions() {
        let mut rows = vec![
            row([10, 0, 0, 1], Status::Alive, &[], None, None),
            row([10, 0, 0, 2], Status::Alive, &[], None, None),
            row([10, 0, 0, 3], Status::Alive, &[], None, None),
            row([10, 0, 0, 4], Status::Alive, &[], None, None),
            row([10, 0, 0, 5], Status::Alive, &[], None, None),
        ];
        // A real name, sorted by name.
        rows[0].mac = Some(mac("00:00:5e:00:53:01"));
        rows[0].vendor = Some("ACME");
        rows[1].mac = Some(mac("00:00:5e:00:53:02"));
        rows[1].vendor = Some("beta labs");
        // Locally administered: no registry can name it.
        rows[2].mac = Some(mac("4a:e6:eb:60:51:02"));
        // Globally unique, no table row.
        rows[3].mac = Some(mac("00:00:5f:00:00:01"));
        // No MAC at all.
        rows[4].mac = None;

        // The names come first, ordered by name; the direction still applies
        // to them, while the no-name tail stays last either way.
        for (dir, named) in [
            (SortDir::Asc, ["10.0.0.1", "10.0.0.2"]),
            (SortDir::Desc, ["10.0.0.2", "10.0.0.1"]),
        ] {
            let order = build_order(&rows, Some((SortColumn::Vendor, dir)), false, "");
            assert_eq!(
                &ips(&rows, &order)[..2],
                named,
                "{dir:?}: the two names must come first, in name order"
            );
            // The three no-name rows fill the tail, in address order (stable).
            let tail: Vec<String> = ips(&rows, &order)[2..].to_vec();
            assert_eq!(
                tail,
                ["10.0.0.3", "10.0.0.4", "10.0.0.5"],
                "{dir:?}: empty, randomized and unknown all sort last"
            );
        }
    }

    /// The Vendor cell and the CSV/TXT exports agree: the user sees the same
    /// literal in both, and it is one of the four documented cases.
    #[test]
    fn the_vendor_cell_is_the_same_literal_in_the_table_and_the_exports() {
        let mut rows = vec![
            row([10, 0, 0, 1], Status::Alive, &[], None, None),
            row([10, 0, 0, 2], Status::Alive, &[], None, None),
            row([10, 0, 0, 3], Status::Alive, &[], None, None),
            row([10, 0, 0, 4], Status::Alive, &[], None, None),
        ];
        rows[0].mac = Some(mac("00:00:5e:00:53:01"));
        rows[0].vendor = Some("MAGNA CARTA");
        rows[1].mac = Some(mac("4a:e6:eb:60:51:02"));
        rows[2].mac = Some(mac("00:00:5f:00:00:01"));
        rows[3].mac = None;

        let mut st = ScanState {
            rows: rows.clone(),
            ..Default::default()
        };
        st.done = rows.len();
        let csv = to_csv(&st);
        let txt = to_txt(&st);
        for (i, expected) in ["MAGNA CARTA", "randomized", "unknown", ""]
            .iter()
            .enumerate()
        {
            let cell = vendors::cell(rows[i].mac.as_ref(), rows[i].vendor);
            assert_eq!(cell, *expected, "row {i}");
            assert!(csv.contains(expected), "csv is missing {expected:?}");
            assert!(txt.contains(expected), "txt is missing {expected:?}");
        }
        // The empty case is still a field, not a missing column.
        assert_eq!(csv.lines().count(), 1 + rows.len());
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
        let asc = build_order(&rows, Some((SortColumn::Mac, SortDir::Asc)), false, "");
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
        let asc = build_order(&rows, Some((SortColumn::Ports, SortDir::Asc)), false, "");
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
        let filtered = build_order(&rows, None, true, "");
        assert_eq!(ips(&rows, &filtered), ["10.0.0.2", "10.0.0.4"]);
        let all = build_order(&rows, None, false, "");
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
        let order = build_order(&rows, Some((SortColumn::Latency, SortDir::Asc)), true, "");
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
            build_order(&st.rows, Some((SortColumn::Ip, SortDir::Desc)), true, "").len(),
            1
        );
        assert_eq!(to_csv(&st).lines().count(), 4);
        assert_eq!(to_txt(&st).lines().count(), 4);
    }
}
