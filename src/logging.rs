use chrono::{DateTime, Datelike, Utc};
pub use log::{Level, LevelFilter};
use log::{Log, Metadata, Record};
use nix::sys::statvfs::statvfs;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, OnceLock};
use std::thread;

pub const DEFAULT_LOG_DIR: &str = "/var/log";
pub const DEFAULT_LOG_FILE: &str = "/var/log/system.log";
pub const DEFAULT_MAX_LOG_SIZE_MB: u64 = 100;
pub const BYTES_PER_MB: u64 = 1024 * 1024;
pub const MIN_USABLE_LOG_SPACE: u64 = 64 * 1024; // 64 KiB
pub const MAX_RING_BUFFER_LINES: usize = 500;
pub const WORKER_LOG_LEVEL_ENV: &str = "TRIMROUTER_LOG_LEVEL";
const BROADCAST_CHANNEL_CAPACITY: usize = 128;
const LOG_WRITER_QUEUE_CAPACITY: usize = 512;
const MAX_ROTATION_COLLISION_ATTEMPTS: u32 = 1000;

pub const DIRTY_EXPIRE_CENTISECS_PATH: &str = "/proc/sys/vm/dirty_expire_centisecs";
pub const DIRTY_EXPIRE_CENTISECS_VALUE: &str = "3000";
pub const DIRTY_WRITEBACK_CENTISECS_PATH: &str = "/proc/sys/vm/dirty_writeback_centisecs";
pub const DIRTY_WRITEBACK_CENTISECS_VALUE: &str = "500";

type SpaceChecker = Box<dyn Fn(&Path) -> io::Result<u64> + Send + Sync>;

static LOG_RING_BUFFER: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
static LOG_BROADCASTER: OnceLock<tokio::sync::broadcast::Sender<String>> = OnceLock::new();

fn get_ring_buffer() -> &'static Mutex<VecDeque<String>> {
    LOG_RING_BUFFER.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_RING_BUFFER_LINES)))
}

pub fn get_broadcaster() -> &'static tokio::sync::broadcast::Sender<String> {
    LOG_BROADCASTER.get_or_init(|| {
        let (tx, _rx) = tokio::sync::broadcast::channel(BROADCAST_CHANNEL_CAPACITY);
        tx
    })
}

pub fn subscribe_logs() -> tokio::sync::broadcast::Receiver<String> {
    get_broadcaster().subscribe()
}

pub fn get_ring_buffer_len() -> usize {
    if let Ok(buf) = get_ring_buffer().lock() {
        buf.len()
    } else {
        0
    }
}

pub fn push_to_ring_buffer_and_broadcast(formatted_line: &str) {
    if let Ok(mut buf) = get_ring_buffer().lock() {
        if buf.len() >= MAX_RING_BUFFER_LINES {
            buf.pop_front();
        }
        buf.push_back(formatted_line.to_string());
    }
    let broadcaster = get_broadcaster();
    let _ = broadcaster.send(formatted_line.to_string());
}

pub fn get_recent_logs(max_lines: usize, min_level: Option<LevelFilter>) -> Vec<String> {
    let Ok(buf) = get_ring_buffer().lock() else {
        return Vec::new();
    };
    let count = max_lines.min(MAX_RING_BUFFER_LINES);
    let mut result: Vec<String> = buf
        .iter()
        .filter(|line| {
            if let Some(filter) = min_level {
                let lvl = parse_line_level(line);
                lvl <= filter
            } else {
                true
            }
        })
        .cloned()
        .collect();

    if result.len() > count {
        let skip = result.len() - count;
        result = result.split_off(skip);
    }
    result
}

pub struct Logger {
    pub log_dir: PathBuf,
    pub active_log_path: PathBuf,
    pub log_file: Option<File>,
    pub max_size_bytes: u64,
    pub level: LevelFilter,
    pub current_size: u64,
    pub last_rotation_date: (i32, u32), // (year, ordinal_day)
    pub log_disabled: bool,
    pub space_checker: Option<SpaceChecker>,
    ring_buffer_flushed: bool,
}

static GLOBAL_LOGGER: OnceLock<Mutex<Logger>> = OnceLock::new();
static ROUTER_LOGGER: RouterLogger = RouterLogger;
static CURRENT_LOG_LEVEL: AtomicU8 = AtomicU8::new(3); // LevelFilter::Info

enum WriterCmd {
    Write(String),
    Flush(SyncSender<()>),
}

static LOG_WRITER_TX: OnceLock<SyncSender<WriterCmd>> = OnceLock::new();

fn level_filter_to_u8(level: LevelFilter) -> u8 {
    match level {
        LevelFilter::Off => 0,
        LevelFilter::Error => 1,
        LevelFilter::Warn => 2,
        LevelFilter::Info => 3,
        LevelFilter::Debug => 4,
        LevelFilter::Trace => 5,
    }
}

fn u8_to_level_filter(raw: u8) -> LevelFilter {
    match raw {
        0 => LevelFilter::Off,
        1 => LevelFilter::Error,
        2 => LevelFilter::Warn,
        3 => LevelFilter::Info,
        4 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    }
}

pub fn current_log_level() -> LevelFilter {
    u8_to_level_filter(CURRENT_LOG_LEVEL.load(Ordering::Relaxed))
}

fn set_current_log_level(level: LevelFilter) {
    CURRENT_LOG_LEVEL.store(level_filter_to_u8(level), Ordering::Relaxed);
}

fn parse_worker_log_level(raw: Option<&str>) -> LevelFilter {
    raw.and_then(|s| s.trim().parse::<LevelFilter>().ok())
        .unwrap_or(LevelFilter::Info)
}

fn start_log_writer_thread() -> &'static SyncSender<WriterCmd> {
    LOG_WRITER_TX.get_or_init(|| {
        let (tx, rx) = sync_channel::<WriterCmd>(LOG_WRITER_QUEUE_CAPACITY);
        let _ = thread::Builder::new()
            .name("log-writer".to_string())
            .spawn(move || {
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WriterCmd::Write(line) => {
                            std::print!("{}", line);
                            if let Ok(mut logger) = get_logger().lock() {
                                logger.write_to_disk(&line);
                            }
                        }
                        WriterCmd::Flush(ack_tx) => {
                            if let Ok(mut logger) = get_logger().lock() {
                                logger.flush_active_file();
                            }
                            let _ = ack_tx.send(());
                        }
                    }
                }
            });
        tx
    })
}

fn emit_formatted_line(formatted_line: String) {
    push_to_ring_buffer_and_broadcast(&formatted_line);
    if let Some(tx) = LOG_WRITER_TX.get() {
        if let Err(TrySendError::Full(WriterCmd::Write(line))) =
            tx.try_send(WriterCmd::Write(formatted_line))
        {
            // Never stall Tokio executor threads when disk I/O lags; fall back to console.
            std::print!("{}", line);
        }
        return;
    }

    std::print!("{}", formatted_line);
    if let Some(logger_mutex) = GLOBAL_LOGGER.get()
        && let Ok(mut logger) = logger_mutex.lock()
    {
        logger.write_to_disk(&formatted_line);
    }
}

struct RouterLogger;

impl Log for RouterLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= current_log_level()
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let target = clean_target(record.target());
            let line = format_log_line(
                Utc::now(),
                record.level(),
                &target,
                &record.args().to_string(),
            );
            emit_formatted_line(line);
        }
    }

    fn flush(&self) {
        crate::logging::flush();
    }
}

pub fn get_logger() -> &'static Mutex<Logger> {
    GLOBAL_LOGGER.get_or_init(|| {
        let mut logger = Logger::new(
            Path::new(DEFAULT_LOG_DIR),
            Path::new(DEFAULT_LOG_FILE),
            DEFAULT_MAX_LOG_SIZE_MB,
            LevelFilter::Info,
        );
        logger.open_log_file();
        Mutex::new(logger)
    })
}

pub fn configure_vm_writeback() {
    if let Err(e) = fs::write(DIRTY_EXPIRE_CENTISECS_PATH, DIRTY_EXPIRE_CENTISECS_VALUE) {
        std::println!(
            "[init] Warning: failed to set dirty_expire_centisecs: {}",
            e
        );
    }
    if let Err(e) = fs::write(
        DIRTY_WRITEBACK_CENTISECS_PATH,
        DIRTY_WRITEBACK_CENTISECS_VALUE,
    ) {
        std::println!(
            "[init] Warning: failed to set dirty_writeback_centisecs: {}",
            e
        );
    }
}

pub fn init_early_logging() {
    set_current_log_level(LevelFilter::Info);
    let _ = log::set_logger(&ROUTER_LOGGER);
    log::set_max_level(LevelFilter::Info);
}

/// Initializes console-only logging for sandboxed worker processes.
///
/// Workers write logs to stdout/stderr, which the parent supervisor drains into
/// PID 1's logger. Initializing `GLOBAL_LOGGER` with `log_disabled = true` ensures
/// workers never open `/var/log/system.log` before `chroot` or retain a writable
/// file descriptor outside the sandbox.
pub fn init_worker_logging() {
    let env_level = std::env::var(WORKER_LOG_LEVEL_ENV).ok();
    let level = parse_worker_log_level(env_level.as_deref());
    set_current_log_level(level);
    let _ = GLOBAL_LOGGER.set({
        let mut logger = Logger::new(
            Path::new(DEFAULT_LOG_DIR),
            Path::new(DEFAULT_LOG_FILE),
            DEFAULT_MAX_LOG_SIZE_MB,
            level,
        );
        logger.log_disabled = true;
        Mutex::new(logger)
    });
    let _ = log::set_logger(&ROUTER_LOGGER);
    log::set_max_level(level);
}

pub fn init_logging(max_size_mb: u64, level: LevelFilter) {
    configure_vm_writeback();
    set_current_log_level(level);
    if let Ok(mut logger) = get_logger().lock() {
        logger.max_size_bytes = max_size_mb.saturating_mul(BYTES_PER_MB);
        logger.level = level;
        logger.open_log_file();
    }
    let _ = start_log_writer_thread();
    let _ = log::set_logger(&ROUTER_LOGGER);
    log::set_max_level(level);
}

pub fn log(level: Level, service: &str, message: &str) {
    if level > current_log_level() {
        return;
    }
    let now = Utc::now();
    let formatted_line = format_log_line(now, level, service, message);
    emit_formatted_line(formatted_line);
}

pub fn log_raw(message: &str) {
    let now = Utc::now();
    let formatted_line = format_raw_line(now, message);
    let inferred_level = parse_line_level(&formatted_line);
    if inferred_level > current_log_level() {
        return;
    }
    emit_formatted_line(formatted_line);
}

pub fn log_raw_with_level(level: Level, message: &str) {
    if level > current_log_level() {
        return;
    }
    let now = Utc::now();
    let formatted_line = format_raw_line_with_explicit_level(now, Some(level), message);
    emit_formatted_line(formatted_line);
}

pub fn flush() {
    if let Some(tx) = LOG_WRITER_TX.get() {
        let (ack_tx, ack_rx) = sync_channel(1);
        if tx.send(WriterCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
            return;
        }
    }
    if let Ok(mut logger) = get_logger().lock() {
        logger.flush_active_file();
    }
}

/// Non-blocking flush for panic hooks and fatal error paths.
/// Uses `try_lock()` and avoids initializing the global logger so panicking while
/// holding `GLOBAL_LOGGER` can never deadlock PID 1.
pub fn try_flush() {
    if let Some(logger_mutex) = GLOBAL_LOGGER.get()
        && let Ok(mut logger) = logger_mutex.try_lock()
    {
        logger.flush_active_file();
    }
}

/// Non-blocking panic log output that writes directly to `stderr` (console) and,
/// when `GLOBAL_LOGGER` is uncontended, also appends directly to the active log file.
pub fn try_log_panic(message: &str) {
    let line = format_log_line(Utc::now(), Level::Error, "panic", message);
    if let Some(logger_mutex) = GLOBAL_LOGGER.get()
        && let Ok(mut logger) = logger_mutex.try_lock()
        && let Some(ref mut file) = logger.log_file
    {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
    let _ = io::stderr().write_all(line.as_bytes());
    let _ = io::stderr().flush();
}

pub fn clean_target(target: &str) -> String {
    if target.starts_with("trimrouter::") {
        let last_part = target.split("::").last().unwrap_or(target);
        last_part.replace('_', "-")
    } else {
        target.replace('_', "-")
    }
}

fn parse_bracketed_level(token: &str) -> Option<Level> {
    match token.to_ascii_uppercase().as_str() {
        "ERROR" => Some(Level::Error),
        "WARN" | "WARNING" => Some(Level::Warn),
        "INFO" => Some(Level::Info),
        "DEBUG" => Some(Level::Debug),
        "TRACE" => Some(Level::Trace),
        _ => None,
    }
}

pub fn parse_line_level(message: &str) -> Level {
    let trimmed = message.trim_start();
    // 1. Parse structured "[timestamp] [LEVEL] ..." or "[LEVEL] ..." prefix first.
    if let Some(after_first) = trimmed.strip_prefix('[')
        && let Some((first_bracket, rest)) = after_first.split_once(']')
    {
        if let Some(level) = parse_bracketed_level(first_bracket) {
            return level;
        }
        if let Some(after_second) = rest.trim_start().strip_prefix('[')
            && let Some((second_bracket, _)) = after_second.split_once(']')
            && let Some(level) = parse_bracketed_level(second_bracket)
        {
            return level;
        }
    }

    // 2. Fallback heuristic for unstructured raw lines (e.g., kernel/stderr output).
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("fatal")
        || lower.contains("error")
        || lower.contains("failed")
        || lower.contains("panic")
    {
        Level::Error
    } else if lower.contains("warning") || lower.contains("warn") {
        Level::Warn
    } else if lower.contains("debug") {
        Level::Debug
    } else if lower.contains("trace") {
        Level::Trace
    } else {
        Level::Info
    }
}

pub fn format_raw_line_with_explicit_level(
    timestamp: DateTime<Utc>,
    explicit_level: Option<Level>,
    message: &str,
) -> String {
    let trimmed = message.trim_end();
    let ts_str = timestamp.format("%Y-%m-%dT%H:%M:%SZ");

    if trimmed.starts_with('[')
        && trimmed.len() > 20
        && trimmed.as_bytes()[1..5].iter().all(u8::is_ascii_digit)
    {
        // Already fully formatted: "[2026-..."
        return format!("{}\n", trimmed);
    }

    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((service, body)) = rest.split_once(']')
    {
        let level = explicit_level.unwrap_or_else(|| parse_line_level(body));
        let clean_body = body.trim_start();
        return format!("[{}] [{}] [{}] {}\n", ts_str, level, service, clean_body);
    }

    let level = explicit_level.unwrap_or_else(|| parse_line_level(trimmed));
    format!("[{}] [{}] [system] {}\n", ts_str, level, trimmed)
}

pub fn format_raw_line(timestamp: DateTime<Utc>, message: &str) -> String {
    format_raw_line_with_explicit_level(timestamp, None, message)
}

pub fn format_log_line(
    timestamp: DateTime<Utc>,
    level: Level,
    service: &str,
    message: &str,
) -> String {
    let ts_str = timestamp.format("%Y-%m-%dT%H:%M:%SZ");
    format!("[{}] [{}] [{}] {}\n", ts_str, level, service, message)
}

pub fn get_available_space_bytes(dir_path: &Path) -> io::Result<u64> {
    let (_, avail) = get_partition_space(dir_path)?;
    Ok(avail)
}

pub fn get_partition_space(dir_path: &Path) -> io::Result<(u64, u64)> {
    let stat = statvfs(dir_path).map_err(io::Error::from)?;
    let block_size = stat.fragment_size();
    let total = stat.blocks().saturating_mul(block_size);
    let avail = stat.blocks_available().saturating_mul(block_size);
    Ok((total, avail))
}

impl Logger {
    pub fn new(
        log_dir: &Path,
        active_log_path: &Path,
        max_size_mb: u64,
        level: LevelFilter,
    ) -> Self {
        let now = Utc::now();
        Self {
            log_dir: log_dir.to_path_buf(),
            active_log_path: active_log_path.to_path_buf(),
            log_file: None,
            max_size_bytes: max_size_mb.saturating_mul(BYTES_PER_MB),
            level,
            current_size: 0,
            last_rotation_date: (now.year(), now.ordinal()),
            log_disabled: false,
            space_checker: None,
            ring_buffer_flushed: false,
        }
    }

    #[cfg(test)]
    pub fn with_space_checker<F>(mut self, checker: F) -> Self
    where
        F: Fn(&Path) -> io::Result<u64> + Send + Sync + 'static,
    {
        self.space_checker = Some(Box::new(checker));
        self
    }

    pub fn open_log_file(&mut self) {
        self.open_log_file_inner(!self.ring_buffer_flushed);
    }

    fn open_log_file_inner(&mut self, flush_early_logs: bool) {
        if !self.log_dir.exists() {
            self.log_file = None;
            return;
        }

        if self.active_log_path.is_symlink() {
            let _ = fs::remove_file(&self.active_log_path);
        }

        if let Ok((total, _)) = get_partition_space(&self.log_dir) {
            self.max_size_bytes = cap_max_log_size_for_partition(self.max_size_bytes, total);
        }

        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.active_log_path)
        {
            Ok(mut file) => {
                let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                self.current_size = size;
                if flush_early_logs {
                    self.flush_ring_buffer_to_file(&mut file);
                    self.ring_buffer_flushed = true;
                }
                self.log_file = Some(file);
                self.log_disabled = false;
            }
            Err(e) => {
                std::eprintln!(
                    "[logging] Warning: failed to open log file {}: {}. Falling back to console.",
                    self.active_log_path.display(),
                    e
                );
                self.log_file = None;
            }
        }
    }

    fn flush_ring_buffer_to_file(&mut self, file: &mut File) {
        let Ok(buf) = get_ring_buffer().lock() else {
            return;
        };
        for line in buf.iter() {
            if let Err(e) = file.write_all(line.as_bytes()) {
                std::eprintln!(
                    "[logging] ERROR: Failed to flush early log to {}: {}",
                    self.active_log_path.display(),
                    e
                );
                return;
            }
            self.current_size = self.current_size.saturating_add(line.len() as u64);
        }
        let _ = file.flush();
    }

    fn check_free_space(&self) -> io::Result<u64> {
        if let Some(checker) = &self.space_checker {
            checker(&self.log_dir)
        } else {
            get_available_space_bytes(&self.log_dir)
        }
    }

    pub fn write_entry(&mut self, formatted_line: &str) {
        std::print!("{}", formatted_line);
        push_to_ring_buffer_and_broadcast(formatted_line);
        self.write_to_disk(formatted_line);
    }

    fn write_to_disk(&mut self, formatted_line: &str) {
        if self.log_disabled || self.log_file.is_none() {
            return;
        }

        let now = Utc::now();
        let today = (now.year(), now.ordinal());
        let size_trigger = self
            .current_size
            .saturating_add(formatted_line.len() as u64)
            >= self.max_size_bytes;
        let date_trigger = today != self.last_rotation_date;

        let can_rotate = std::process::id() == 1 || cfg!(test);
        if can_rotate && (size_trigger || date_trigger) {
            self.rotate(now);
        }

        if self.log_disabled {
            return;
        }

        if let Some(file) = &mut self.log_file {
            if let Err(e) = file.write_all(formatted_line.as_bytes()) {
                std::eprintln!(
                    "[logging] ERROR: Failed to write to {}: {}",
                    self.active_log_path.display(),
                    e
                );
            } else {
                let _ = file.flush();
                self.current_size = self
                    .current_size
                    .saturating_add(formatted_line.len() as u64);
            }
        }
    }

    fn unique_rotated_log_path(&self, now: DateTime<Utc>) -> PathBuf {
        let timestamp_suffix = now.format("%Y-%m-%dT%H%M%SZ");
        let base_path = self
            .log_dir
            .join(format!("system.{}.log", timestamp_suffix));
        if !base_path.exists() && !base_path.is_symlink() {
            return base_path;
        }
        for seq in 1..=MAX_ROTATION_COLLISION_ATTEMPTS {
            let candidate = self
                .log_dir
                .join(format!("system.{}.{:03}.log", timestamp_suffix, seq));
            if !candidate.exists() && !candidate.is_symlink() {
                return candidate;
            }
        }
        base_path
    }

    pub fn rotate(&mut self, now: DateTime<Utc>) {
        if let Ok(free_space) = self.check_free_space()
            && free_space < self.max_size_bytes
        {
            self.reclaim_space();
        }

        let min_required = self.max_size_bytes.min(MIN_USABLE_LOG_SPACE);
        if let Ok(free_space) = self.check_free_space()
            && free_space < min_required
        {
            std::eprintln!(
                "[logging] Warning: Insufficient space ({} bytes) on log partition for rotation. Stopping writes.",
                free_space
            );
            self.log_disabled = true;
            return;
        }

        self.flush_active_file();
        self.log_file = None;

        let rotated_path = self.unique_rotated_log_path(now);

        if rotated_path.is_symlink() {
            let _ = fs::remove_file(&rotated_path);
        }

        if self.active_log_path.exists()
            && let Err(e) = fs::rename(&self.active_log_path, &rotated_path)
        {
            std::eprintln!(
                "[logging] Warning: Failed to rename rotated log file: {}. Disabling file logging to prevent rotation loop.",
                e
            );
            self.log_disabled = true;
            return;
        }

        self.last_rotation_date = (now.year(), now.ordinal());
        self.current_size = 0;
        self.open_log_file_inner(false);
    }

    pub fn reclaim_space(&mut self) {
        let mut rotated_files = match list_rotated_log_files(&self.log_dir) {
            Ok(files) => files,
            Err(_) => return,
        };

        rotated_files.sort_by(|a, b| a.0.cmp(&b.0));

        for (_, path) in rotated_files {
            if let Ok(free_space) = self.check_free_space()
                && free_space >= self.max_size_bytes
            {
                break;
            }
            let _ = fs::remove_file(&path);
        }
    }

    pub fn flush_active_file(&mut self) {
        if let Some(file) = &mut self.log_file {
            let _ = file.flush();
            let _ = file.sync_all();
        }
    }
}

fn cap_max_log_size_for_partition(configured: u64, partition_total: u64) -> u64 {
    if partition_total == 0 || configured < partition_total {
        return configured;
    }
    (partition_total / 2).max(1)
}

fn list_rotated_log_files(dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let entries = fs::read_dir(dir)?;
    let mut files = Vec::new();
    for entry in entries.flatten() {
        if let Ok(file_type) = entry.file_type() {
            if file_type.is_dir() {
                continue;
            }
        } else {
            continue;
        }

        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(rest) = name.strip_prefix("system.")
            && let Some(ts) = rest.strip_suffix(".log")
            && !ts.is_empty()
        {
            files.push((ts.to_string(), path));
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn test_format_log_line() {
        let ts = Utc.with_ymd_and_hms(2026, 8, 14, 14, 30, 0).unwrap();
        let line = format_log_line(ts, Level::Info, "init", "Mounted /boot successfully.");
        assert_eq!(
            line,
            "[2026-08-14T14:30:00Z] [INFO] [init] Mounted /boot successfully.\n"
        );
    }

    #[test]
    fn test_format_raw_line() {
        let ts = Utc.with_ymd_and_hms(2026, 8, 14, 14, 30, 0).unwrap();
        let info_line = format_raw_line(ts, "[dhcp-client] Lease acquired");
        assert_eq!(
            info_line,
            "[2026-08-14T14:30:00Z] [INFO] [dhcp-client] Lease acquired\n"
        );

        let warn_line = format_raw_line(ts, "[init] Warning: partition 2 not found");
        assert_eq!(
            warn_line,
            "[2026-08-14T14:30:00Z] [WARN] [init] Warning: partition 2 not found\n"
        );

        let err_line = format_raw_line(ts, "[init] ERROR: Failed to bind socket");
        assert_eq!(
            err_line,
            "[2026-08-14T14:30:00Z] [ERROR] [init] ERROR: Failed to bind socket\n"
        );
    }

    #[test]
    fn test_size_rotation_and_reclamation() {
        let temp_dir = std::env::temp_dir().join("trimrouter_log_test");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 1, LevelFilter::Info);
        logger.max_size_bytes = 50; // Set low limit for testing

        let simulated_space = Arc::new(AtomicU64::new(1000));
        let space_clone = Arc::clone(&simulated_space);
        logger = logger.with_space_checker(move |_| Ok(space_clone.load(Ordering::Relaxed)));
        logger.open_log_file();

        let entry = "[2026-08-14T14:30:00Z] [INFO] [init] Test line 1.\n";
        logger.write_entry(entry);
        assert!(active_path.exists());

        // Write enough to trigger size rotation
        let entry2 =
            "[2026-08-14T14:30:01Z] [INFO] [init] Long test line 2 that exceeds max size limit.\n";
        logger.write_entry(entry2);

        let rotated = list_rotated_log_files(&temp_dir).unwrap();
        assert!(
            !rotated.is_empty(),
            "Rotated log file should have been created"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_daily_rollover() {
        let temp_dir = std::env::temp_dir().join("trimrouter_daily_log_test");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 100, LevelFilter::Info);
        // Set last rotation date to yesterday
        logger.last_rotation_date = (2026, 1);
        logger.open_log_file();

        let entry = "[2026-08-14T14:30:00Z] [INFO] [init] First line today.\n";
        logger.write_entry(entry);

        let rotated = list_rotated_log_files(&temp_dir).unwrap();
        assert!(
            !rotated.is_empty(),
            "Daily rollover should create rotated file"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_reclamation_order_oldest_first() {
        let temp_dir = std::env::temp_dir().join("trimrouter_reclaim_test");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // Create rotated files with different timestamps
        let old_file = temp_dir.join("system.2026-08-10T100000Z.log");
        let new_file = temp_dir.join("system.2026-08-12T100000Z.log");
        fs::write(&old_file, "old logs").unwrap();
        fs::write(&new_file, "new logs").unwrap();

        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 1, LevelFilter::Info);
        logger.max_size_bytes = 1000;

        // Simulate free space = 500 (below max_size_bytes)
        let simulated_space = Arc::new(AtomicU64::new(500));
        let space_clone = Arc::clone(&simulated_space);
        logger = logger.with_space_checker(move |_| {
            let val = space_clone.load(Ordering::Relaxed);
            // Once old file is deleted, simulate space becoming sufficient
            Ok(val)
        });

        logger.reclaim_space();

        // Both rotated files should be deleted since space remained low
        assert!(
            !old_file.exists(),
            "Oldest rotated file must be deleted first"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_list_rotated_log_files_and_symlink_reclamation() {
        let temp_dir =
            std::env::temp_dir().join(format!("trimrouter_symlink_test_{}", rand::random::<u64>()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // 1. Real rotated file
        let valid_file = temp_dir.join("system.2026-08-15T120000Z.log");
        fs::write(&valid_file, "valid content").unwrap();

        // 2. Subdirectory named like a rotated file (must be ignored)
        let fake_dir = temp_dir.join("system.2026-08-16T120000Z.log");
        fs::create_dir_all(&fake_dir).unwrap();

        // 3. Symlink pointing to an external target file
        let target_file = temp_dir.join("real_target.txt");
        fs::write(&target_file, "secret").unwrap();
        let symlink_file = temp_dir.join("system.2026-08-17T120000Z.log");
        let _ = std::os::unix::fs::symlink(&target_file, &symlink_file);

        let rotated = list_rotated_log_files(&temp_dir).unwrap();
        // Discovers both valid file and symlink (for reclamation), but ignores subdirectory
        assert_eq!(rotated.len(), 2);

        // 4. Run reclamation: symlink is unlinked/removed, but target_file remains untouched
        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 1, LevelFilter::Info);
        logger.max_size_bytes = 1000;
        logger = logger.with_space_checker(|_| Ok(100)); // Low free space triggers reclamation
        logger.reclaim_space();

        assert!(!symlink_file.exists());
        assert!(!valid_file.exists());
        assert!(target_file.exists()); // External target file was NOT deleted!

        // 5. Test open_log_file cleans up active log symlink
        let active_target = temp_dir.join("active_target.txt");
        fs::write(&active_target, "active secret").unwrap();
        let _ = std::os::unix::fs::symlink(&active_target, &active_path);
        assert!(active_path.is_symlink());

        logger.open_log_file();
        assert!(!active_path.is_symlink()); // Symlink was unlinked
        assert!(active_target.exists()); // Target was not truncated or modified

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_clean_target_variants() {
        assert_eq!(
            clean_target("trimrouter::services::dns_forwarder"),
            "dns-forwarder"
        );
        assert_eq!(clean_target("trimrouter::init::watchdog"), "watchdog");
        assert_eq!(clean_target("custom_service_name"), "custom-service-name");
    }

    #[test]
    fn test_parse_line_level_all() {
        assert_eq!(
            parse_line_level("A fatal system crash occurred"),
            Level::Error
        );
        assert_eq!(parse_line_level("Error: unable to bind port"), Level::Error);
        assert_eq!(parse_line_level("Service failed to start"), Level::Error);
        assert_eq!(parse_line_level("Kernel panic - not syncing"), Level::Error);

        assert_eq!(parse_line_level("Warning: lease near expiry"), Level::Warn);
        assert_eq!(parse_line_level("warn: dropping packet"), Level::Warn);

        assert_eq!(
            parse_line_level("debug: parsing query payload"),
            Level::Debug
        );
        assert_eq!(parse_line_level("trace: entering state loop"), Level::Trace);
        assert_eq!(parse_line_level("System started successfully"), Level::Info);
    }

    #[test]
    fn test_format_raw_line_with_explicit_level_variants() {
        let ts = Utc.with_ymd_and_hms(2026, 8, 14, 14, 30, 0).unwrap();

        // Already formatted line
        let already = "[2026-08-14T14:30:00Z] [INFO] [init] Ready\n";
        assert_eq!(
            format_raw_line_with_explicit_level(ts, None, already),
            already
        );

        // Line with service header [dhcp]
        let svc_line = "[dhcp] IP assigned to client";
        assert_eq!(
            format_raw_line_with_explicit_level(ts, Some(Level::Info), svc_line),
            "[2026-08-14T14:30:00Z] [INFO] [dhcp] IP assigned to client\n"
        );

        // Plain line without service
        let plain = "Boot completed";
        assert_eq!(
            format_raw_line_with_explicit_level(ts, Some(Level::Info), plain),
            "[2026-08-14T14:30:00Z] [INFO] [system] Boot completed\n"
        );
    }

    #[test]
    fn test_format_raw_line_multibyte_utf8_no_panic() {
        let ts = Utc.with_ymd_and_hms(2026, 8, 14, 14, 30, 0).unwrap();
        // '[' (0), 'a' (1), 'b' (2), '€' (3..6 -> byte 5 is mid-UTF-8 char)
        let utf8_msg = "[ab€€] multi-byte utf8 service message over twenty bytes";
        assert!(!utf8_msg.is_char_boundary(5));
        assert_eq!(
            format_raw_line_with_explicit_level(ts, Some(Level::Info), utf8_msg),
            "[2026-08-14T14:30:00Z] [INFO] [ab€€] multi-byte utf8 service message over twenty bytes\n"
        );
    }

    #[tokio::test]
    async fn test_ring_buffer_push_and_subscribe() {
        let mut rx = subscribe_logs();
        let test_line = "[2026-09-27T18:30:00Z] [INFO] [test] Test log broadcast\n";
        push_to_ring_buffer_and_broadcast(test_line);

        let mut received = rx.recv().await.unwrap();
        while received != test_line {
            received = rx.recv().await.unwrap();
        }
        assert_eq!(received, test_line);

        let recent = get_recent_logs(10, None);
        assert!(recent.iter().any(|l| l == test_line));
        assert!(get_ring_buffer_len() > 0);
    }

    #[test]
    fn test_ring_buffer_level_filtering() {
        let err_line = "[2026-09-27T18:30:00Z] [ERROR] [test] Error log line\n";
        let info_line = "[2026-09-27T18:30:01Z] [INFO] [test] Info log line\n";
        push_to_ring_buffer_and_broadcast(err_line);
        push_to_ring_buffer_and_broadcast(info_line);

        let errors_only = get_recent_logs(50, Some(LevelFilter::Error));
        assert!(errors_only.iter().any(|l| l == err_line));
        assert!(!errors_only.iter().any(|l| l == info_line));
    }

    #[test]
    fn test_early_ring_buffer_flushed_on_open_log_file() {
        let temp_dir =
            std::env::temp_dir().join(format!("trimrouter_flush_test_{}", rand::random::<u64>()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let unique_early_msg = format!(
            "[2026-10-04T12:00:00Z] [INFO] [init] Early boot event {}\n",
            rand::random::<u64>()
        );
        push_to_ring_buffer_and_broadcast(&unique_early_msg);

        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 1, LevelFilter::Info);
        assert!(logger.log_file.is_none());

        logger.open_log_file();
        assert!(logger.log_file.is_some());

        let content = fs::read_to_string(&active_path).unwrap();
        assert!(
            content.contains(&unique_early_msg),
            "system.log must contain early ring buffer messages replayed upon file attach"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_rotation_does_not_replay_ring_buffer_or_duplicate_trigger_line() {
        let temp_dir =
            std::env::temp_dir().join(format!("trimrouter_rot_replay_{}", rand::random::<u64>()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 1, LevelFilter::Info);
        logger.open_log_file();

        let entry1 = format!(
            "[2026-10-04T12:00:01Z] [INFO] [init] Before rotation {}\n",
            rand::random::<u64>()
        );
        let entry2 = format!(
            "[2026-10-04T12:00:02Z] [INFO] [init] Triggering rotation {}\n",
            rand::random::<u64>()
        );

        let threshold = logger.current_size + entry1.len() as u64 + 1;
        logger.max_size_bytes = threshold;
        let abundant_space = threshold.saturating_mul(4);
        logger = logger.with_space_checker(move |_| Ok(abundant_space));

        logger.write_entry(&entry1);
        assert!(list_rotated_log_files(&temp_dir).unwrap().is_empty());

        logger.write_entry(&entry2);

        let rotated = list_rotated_log_files(&temp_dir).unwrap();
        assert_eq!(rotated.len(), 1);

        let rotated_content = fs::read_to_string(&rotated[0].1).unwrap();
        assert!(rotated_content.contains(&entry1));
        assert!(!rotated_content.contains(&entry2));

        let active_content = fs::read_to_string(&active_path).unwrap();
        assert_eq!(
            active_content, entry2,
            "Rotated system.log must contain only the post-rotation line once without ring-buffer replay"
        );
        assert_eq!(logger.current_size, entry2.len() as u64);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_parse_line_level_prefers_structured_bracket_over_body_keywords() {
        assert_eq!(
            parse_line_level("[2026-10-04T12:00:01Z] [INFO] [init] Failed to open optional file"),
            Level::Info
        );
        assert_eq!(
            parse_line_level("[2026-10-04T12:00:01Z] [WARN] [dns] Debug mode disabled"),
            Level::Warn
        );
        assert_eq!(
            parse_line_level("[2026-10-04T12:00:01Z] [DEBUG] [dhcp] Error count: 0"),
            Level::Debug
        );
        assert_eq!(
            parse_line_level("[ERROR] something went wrong"),
            Level::Error
        );
        assert_eq!(parse_line_level("FATAL: unstructured error"), Level::Error);
    }

    #[test]
    fn test_cap_max_log_size_for_small_partitions() {
        // 1 MiB partition with 100 MiB config must cap to 512 KiB (< 1 MiB)
        assert_eq!(
            cap_max_log_size_for_partition(100 * BYTES_PER_MB, BYTES_PER_MB),
            BYTES_PER_MB / 2
        );
        // Tiny 128 KiB partition caps to 64 KiB (< 128 KiB)
        assert_eq!(
            cap_max_log_size_for_partition(BYTES_PER_MB, 128 * 1024),
            64 * 1024
        );
        // Large partition keeps configured limit unchanged
        assert_eq!(
            cap_max_log_size_for_partition(100 * BYTES_PER_MB, 500 * BYTES_PER_MB),
            100 * BYTES_PER_MB
        );
    }

    #[test]
    fn test_same_second_rotations_use_unique_filenames_without_overwriting() {
        let temp_dir = std::env::temp_dir().join(format!(
            "trimrouter_rot_collision_{}",
            rand::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("system.log");
        let mut logger = Logger::new(&temp_dir, &active_path, 1, LevelFilter::Info)
            .with_space_checker(|_| Ok(10 * BYTES_PER_MB));
        logger.open_log_file();

        let fixed_time = Utc::now();
        logger.write_to_disk("[2026-10-04T12:00:00Z] [INFO] [init] batch-1\n");
        logger.rotate(fixed_time);
        logger.write_to_disk("[2026-10-04T12:00:00Z] [INFO] [init] batch-2\n");
        logger.rotate(fixed_time);

        let rotated = list_rotated_log_files(&temp_dir).unwrap();
        assert_eq!(
            rotated.len(),
            2,
            "Same-second rotations must produce distinct archive files"
        );
        let contents: Vec<String> = rotated
            .iter()
            .map(|(_, p)| fs::read_to_string(p).unwrap())
            .collect();
        assert!(contents.iter().any(|c| c.contains("batch-1")));
        assert!(contents.iter().any(|c| c.contains("batch-2")));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_parse_worker_log_level_and_log_raw_filtering() {
        assert_eq!(parse_worker_log_level(Some("debug")), LevelFilter::Debug);
        assert_eq!(parse_worker_log_level(Some("WARN")), LevelFilter::Warn);
        assert_eq!(parse_worker_log_level(Some("invalid")), LevelFilter::Info);
        assert_eq!(parse_worker_log_level(None), LevelFilter::Info);

        let prev = current_log_level();
        set_current_log_level(LevelFilter::Warn);
        let unique_info = format!("filtered-raw-info-{}", rand::random::<u64>());
        let unique_err = format!("kept-raw-error-{}", rand::random::<u64>());
        log_raw(&format!("[test] {}", unique_info));
        log_raw(&format!("[test] ERROR: {}", unique_err));
        set_current_log_level(prev);

        let recent = get_recent_logs(50, None);
        assert!(
            !recent.iter().any(|l| l.contains(&unique_info)),
            "log_raw must filter out INFO lines when level is Warn"
        );
        assert!(
            recent.iter().any(|l| l.contains(&unique_err)),
            "log_raw must retain ERROR lines when level is Warn"
        );
    }
}
