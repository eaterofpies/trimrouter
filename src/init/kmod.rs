use kobject_uevent::{ActionType, UEvent};
use log::{debug, error, info, warn};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_KOBJECT_UEVENT};
use nix::fcntl::{OFlag, open};
use nix::mount::MsFlags;
use nix::sys::socket::{setsockopt, sockopt};
use nix::sys::stat::Mode;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

/// Default receive buffer size (16 MiB) for the Netlink uevent socket to prevent drops during coldplug storms.
const UEVENT_RCVBUF_SIZE: usize = 16 * 1024 * 1024;
const UEVENT_RECV_BUF_SIZE: usize = 8192;
const UEVENT_MULTICAST_GROUP: u32 = 1;
const KERNEL_NETLINK_PID: u32 = 0;
const MAX_ENOBUFS_DRAIN_PACKETS: usize = 4096;

/// Tracks already-loaded kernel modules in user-space.
/// While the Linux kernel handles duplicate loads safely by returning `EEXIST` (which we catch and ignore),
/// caching loaded modules here prevents redundant disk I/O and expensive decompression CPU cycles (e.g. gzip/xz/zstd).
static LOADED_MODULES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn get_loaded_modules() -> &'static Mutex<HashSet<String>> {
    LOADED_MODULES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Resolves the active kernel release name.
fn get_kernel_release() -> String {
    if let Ok(uts) = nix::sys::utsname::uname()
        && let Some(release) = uts.release().to_str()
    {
        return release.to_string();
    }
    String::new()
}

fn find_module_recursive(dir: &Path, base_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir()
            && let Some(found) = find_module_recursive(&path, base_name)
        {
            return Some(found);
        }
        if ft.is_file()
            && let Some(file_name_str) = path.file_name().and_then(|n| n.to_str())
        {
            let stem = file_name_str
                .split('.')
                .next()
                .unwrap_or(file_name_str)
                .replace('_', "-");
            let target_stem = base_name
                .split('.')
                .next()
                .unwrap_or(base_name)
                .replace('_', "-");
            if stem == target_stem {
                return Some(path);
            }
        }
    }
    None
}

fn find_module_file(name: &str) -> Option<PathBuf> {
    // Raw modaliases contain subsystem prefixes with colons (e.g. `acpi:PNP0A03:`, `platform:alarmtimer`).
    // Real module file names never contain colons, slashes, directory traversals, or null bytes.
    if name.contains(':') || name.contains('/') || name.contains("..") || name.contains('\0') {
        return None;
    }
    let normalized = name.replace('_', "-");
    if let Some(dep_map) = get_or_load_dep_map()
        && let Some((path, _)) = dep_map.get(&normalized)
    {
        return Some(path.clone());
    }
    let kdir = get_kernel_release();
    if kdir.is_empty() {
        return None;
    }
    let modules_dir = Path::new("/lib/modules").join(kdir);
    let base_name = format!("{}.ko", name);
    find_module_recursive(&modules_dir, &base_name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadModuleResult {
    Loaded,
    NoDevice,
}

/// Flag to finit_module indicating that the file is compressed and the kernel should decompress it.
const MODULE_INIT_COMPRESSED_FILE: u32 = 0x0004;

fn load_module_with_params(path: &Path, params: &[String]) -> Result<LoadModuleResult, io::Error> {
    debug!("[init] Loading kernel module: {:?}", path);
    // Open with O_NOFOLLOW | O_CLOEXEC so symlinks in /lib/modules are rejected atomically.
    let fd = open(
        path,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = fs::File::from(fd);
    let param_str = params.join(" ");
    let param = CString::new(param_str).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Module parameter contains NUL byte",
        )
    })?;

    let mut flags = nix::kmod::ModuleInitFlags::empty();
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    if extension == "xz" || extension == "gz" || extension == "zst" {
        flags = nix::kmod::ModuleInitFlags::from_bits_retain(MODULE_INIT_COMPRESSED_FILE);
    }

    if let Err(e) = nix::kmod::finit_module(&file, &param, flags) {
        match e {
            nix::errno::Errno::EEXIST => Ok(LoadModuleResult::Loaded),
            nix::errno::Errno::ENODEV | nix::errno::Errno::ENXIO => {
                debug!(
                    "[init] Module {:?} probe returned {}: hardware not present",
                    path, e
                );
                Ok(LoadModuleResult::NoDevice)
            }
            _ => Err(io::Error::other(e.to_string())),
        }
    } else {
        Ok(LoadModuleResult::Loaded)
    }
}

fn load_single_module_with_params(
    mod_name: &str,
    params: &[String],
) -> Result<LoadModuleResult, io::Error> {
    let path = match find_module_file(mod_name) {
        Some(p) => p,
        None => {
            debug!(
                "[init] Module {} not found in /lib/modules, assuming built-in or not needed.",
                mod_name
            );
            return Ok(LoadModuleResult::Loaded);
        }
    };

    match load_module_with_params(&path, params) {
        Ok(LoadModuleResult::Loaded) => {
            info!("[init] Successfully loaded module {}", mod_name);
            Ok(LoadModuleResult::Loaded)
        }
        Ok(LoadModuleResult::NoDevice) => Ok(LoadModuleResult::NoDevice),
        Err(e) => {
            error!("[init] Failed to load module {}: {}", mod_name, e);
            Err(e)
        }
    }
}

fn is_safe_relative_module_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return false;
    }
    path.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    })
}

fn parse_modules_dep(
    dep_file_path: &Path,
    modules_dir: &Path,
) -> HashMap<String, (PathBuf, Vec<String>)> {
    let mut map = HashMap::new();
    let content = match fs::read_to_string(dep_file_path) {
        Ok(c) => c,
        Err(_) => return map,
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.is_empty() {
            continue;
        }
        let mod_path_str = parts[0].trim();
        let mod_path = Path::new(mod_path_str);
        if !is_safe_relative_module_path(mod_path) {
            warn!(
                "[init] Ignoring unsafe module path '{}' in modules.dep",
                mod_path_str
            );
            continue;
        }
        let stem = match mod_path
            .file_name()
            .and_then(|f| f.to_str())
            .map(|f| f.split('.').next().unwrap_or(f).replace('_', "-"))
        {
            Some(s) => s,
            None => continue,
        };

        let mut deps = Vec::new();
        if parts.len() > 1 {
            for dep in parts[1].split_whitespace() {
                let dep_path = Path::new(dep.trim());
                let dep_stem = dep_path
                    .file_name()
                    .and_then(|f| f.to_str())
                    .map(|f| f.split('.').next().unwrap_or(f).replace('_', "-"))
                    .unwrap_or_default();
                if !dep_stem.is_empty() {
                    deps.push(dep_stem);
                }
            }
        }
        map.insert(stem, (modules_dir.join(mod_path), deps));
    }
    map
}

pub const MAX_DEP_RECURSION_DEPTH: usize = 64;

fn resolve_deps_recursive(
    mod_name: &str,
    dep_map: &HashMap<String, (PathBuf, Vec<String>)>,
    resolved: &mut Vec<PathBuf>,
    visited: &mut HashSet<String>,
) {
    resolve_deps_recursive_internal(mod_name, dep_map, resolved, visited, 0);
}

fn resolve_deps_recursive_internal(
    mod_name: &str,
    dep_map: &HashMap<String, (PathBuf, Vec<String>)>,
    resolved: &mut Vec<PathBuf>,
    visited: &mut HashSet<String>,
    depth: usize,
) {
    if depth > MAX_DEP_RECURSION_DEPTH {
        warn!(
            "[init] Maximum dependency recursion depth ({}) exceeded while resolving {}",
            MAX_DEP_RECURSION_DEPTH, mod_name
        );
        return;
    }
    let normalized = mod_name.replace('_', "-");
    if visited.contains(&normalized) {
        return;
    }
    visited.insert(normalized.clone());

    if let Some((path, deps)) = dep_map.get(&normalized) {
        for dep in deps {
            resolve_deps_recursive_internal(dep, dep_map, resolved, visited, depth + 1);
        }
        resolved.push(path.clone());
    }
}

fn load_resolved_module_paths_with<F>(resolved: &[PathBuf], mut loader: F) -> bool
where
    F: FnMut(&Path) -> Result<LoadModuleResult, std::io::Error>,
{
    if resolved.is_empty() {
        return false;
    }
    let mut all_loaded = true;
    for path in resolved {
        let stem = match path
            .file_name()
            .and_then(|f| f.to_str())
            .map(|f| f.split('.').next().unwrap_or(f).replace('_', "-"))
        {
            Some(s) => s,
            None => {
                all_loaded = false;
                continue;
            }
        };

        let loaded = get_loaded_modules()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !loaded.contains(&stem) {
            drop(loaded);
            match loader(path) {
                Ok(LoadModuleResult::Loaded) => {
                    info!("[init] Successfully loaded module {}", stem);
                    get_loaded_modules()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(stem.clone());
                }
                Ok(LoadModuleResult::NoDevice) => {
                    // Hardware not present; signal caller to continue trying fallback candidates
                    all_loaded = false;
                }
                Err(e) => {
                    error!("[init] Failed to load module {} ({:?}): {}", stem, path, e);
                    all_loaded = false;
                }
            }
        }
    }
    all_loaded
}

fn load_resolved_module_paths(resolved: &[PathBuf], params: &[String]) -> bool {
    let last_path = resolved.last();
    load_resolved_module_paths_with(resolved, |path| {
        if last_path.is_some_and(|p| p.as_path() == path) {
            load_module_with_params(path, params)
        } else {
            load_module_with_params(path, &[])
        }
    })
}

fn load_module_with_dep_map(mod_name: &str, dep_map: &DepMap, params: &[String]) -> bool {
    let candidates = resolve_alias(mod_name);
    let mut any_success = false;

    for actual_name in &candidates {
        let normalized = actual_name.replace('_', "-");
        {
            let loaded = get_loaded_modules()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if loaded.contains(&normalized) {
                any_success = true;
                continue;
            }
        }

        let mut resolved = Vec::new();
        let mut visited = HashSet::new();
        resolve_deps_recursive(actual_name, dep_map, &mut resolved, &mut visited);

        if resolved.is_empty() {
            if !actual_name.contains(':')
                && matches!(
                    load_single_module_with_params(actual_name, params),
                    Ok(LoadModuleResult::Loaded)
                )
            {
                any_success = true;
            }
            continue;
        }

        if load_resolved_module_paths(&resolved, params) {
            any_success = true;
            break; // Successfully loaded this candidate module, stop trying other candidates!
        }
    }

    any_success
}

pub fn load_module_with_dependencies(mod_name: &str) {
    let _ = load_module_with_dependencies_and_params(mod_name, &[]);
}

pub fn load_module_with_dependencies_and_params(mod_name: &str, params: &[String]) -> bool {
    if let Some(dep_map) = get_or_load_dep_map() {
        let loaded = load_module_with_dep_map(mod_name, &dep_map, params);
        // Suppress errors for raw hardware modaliases (contain ':') that don't match any kernel module
        if !loaded && !mod_name.contains(':') {
            error!(
                "[init] ERROR: All candidate modules for {} failed to load!",
                mod_name
            );
        }
        return loaded;
    }

    let candidates = resolve_alias(mod_name);
    let mut any_success = false;
    for actual_name in &candidates {
        if matches!(
            load_single_module_with_params(actual_name, params),
            Ok(LoadModuleResult::Loaded)
        ) {
            any_success = true;
        }
    }
    // Suppress errors for raw hardware modaliases (contain ':') that don't match any kernel module
    if !any_success && !mod_name.contains(':') {
        error!(
            "[init] ERROR: All candidate modules for {} failed to load!",
            mod_name
        );
    }
    any_success
}

type DepMap = HashMap<String, (PathBuf, Vec<String>)>;
static DEP_CACHE: OnceLock<Mutex<Option<Arc<DepMap>>>> = OnceLock::new();

fn get_dep_cache() -> &'static Mutex<Option<Arc<DepMap>>> {
    DEP_CACHE.get_or_init(|| Mutex::new(None))
}

fn get_or_load_dep_map() -> Option<Arc<DepMap>> {
    let kdir = get_kernel_release();
    if kdir.is_empty() {
        return None;
    }
    let mut cache_guard = match get_dep_cache().lock() {
        Ok(g) => g,
        Err(_) => return None,
    };
    if let Some(map) = cache_guard.as_ref() {
        return Some(Arc::clone(map));
    }
    let modules_dir = Path::new("/lib/modules").join(&kdir);
    let dep_file_path = modules_dir.join("modules.dep");
    if !dep_file_path.exists() {
        return None;
    }
    let map = Arc::new(parse_modules_dep(&dep_file_path, &modules_dir));
    *cache_guard = Some(Arc::clone(&map));
    Some(map)
}

type ModuleAlias = (Vec<char>, String);
type AliasCache = Option<Vec<ModuleAlias>>;

static ALIAS_CACHE: OnceLock<Mutex<AliasCache>> = OnceLock::new();

fn get_alias_cache() -> &'static Mutex<AliasCache> {
    ALIAS_CACHE.get_or_init(|| Mutex::new(None))
}

pub fn invalidate_module_caches() {
    if let Ok(mut guard) = get_alias_cache().lock() {
        *guard = None;
    }
    if let Ok(mut guard) = get_dep_cache().lock() {
        *guard = None;
    }
}

pub fn activate_boot_modules() {
    let kdir = get_kernel_release();
    if kdir.is_empty() {
        warn!("[init] Skipping boot module activation: unknown kernel release");
        return;
    }
    let boot_img = Path::new("/boot/modules.erofs");
    let lib_mods = Path::new("/lib/modules");
    if !boot_img.exists() {
        warn!(
            "[init] No module image {} found on boot partition",
            boot_img.display()
        );
        return;
    }

    load_module_with_dependencies("crc32_generic");
    load_module_with_dependencies("crc32-pclmul");
    load_module_with_dependencies("crc32c_generic");
    load_module_with_dependencies("crc32c-intel");
    load_module_with_dependencies("libcrc32c");
    load_module_with_dependencies("erofs");

    if let Err(e) = nix::mount::mount(
        Some(boot_img),
        lib_mods,
        Some("erofs"),
        MsFlags::MS_RDONLY,
        None::<&Path>,
    ) {
        warn!("[init] Warning: failed to mount EROFS module image: {}", e);
        return;
    }

    info!(
        "[init] Mounted {} over /lib/modules (full module set)",
        boot_img.display()
    );
    invalidate_module_caches();
    trigger_uevents();
}

pub fn load_required_modules() {
    // Only load essential crypto, filesystem, and netfilter modules needed during early boot:
    let modules = [
        "crc32_generic",
        "crc32-pclmul",
        "crc32c_generic",
        "crc32c-intel",
        "libcrc32c",
        "fat",
        "vfat",
        "erofs",
        "nls_cp437",
        "nls_ascii",
        "nls_utf8",
        "nls_iso8859_1",
        "nft_chain_nat",
        "nft_ct",
        "nft_masq",
    ];

    if let Some(dep_map) = get_or_load_dep_map() {
        for mod_name in &modules {
            let _ = load_module_with_dep_map(mod_name, &dep_map, &[]);
        }
    } else {
        for mod_name in &modules {
            load_module_with_dependencies(mod_name);
        }
    }
}

fn wildcard_match(pattern: &[char], input: &[char]) -> bool {
    let (mut p_idx, mut s_idx) = (0, 0);
    let (mut star_idx, mut match_idx) = (None, 0);

    while s_idx < input.len() {
        if p_idx < pattern.len() && (pattern[p_idx] == '?' || pattern[p_idx] == input[s_idx]) {
            p_idx += 1;
            s_idx += 1;
        } else if p_idx < pattern.len() && pattern[p_idx] == '*' {
            star_idx = Some(p_idx);
            p_idx += 1;
            match_idx = s_idx;
        } else if let Some(star) = star_idx {
            p_idx = star + 1;
            match_idx += 1;
            s_idx = match_idx;
        } else {
            return false;
        }
    }

    while p_idx < pattern.len() && pattern[p_idx] == '*' {
        p_idx += 1;
    }

    p_idx == pattern.len()
}

fn parse_modules_alias_line(line: &str) -> Option<(Vec<char>, String)> {
    let mut parts = line.split_whitespace();
    let is_alias = parts.next()? == "alias";
    if !is_alias {
        return None;
    }
    let pattern = parts.next()?;
    let module = parts.next()?;
    Some((pattern.chars().collect(), module.to_string()))
}

fn load_alias_list(kdir: &str) -> Vec<(Vec<char>, String)> {
    let alias_file_path = Path::new("/lib/modules").join(kdir).join("modules.alias");
    let Ok(content) = fs::read_to_string(alias_file_path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(parse_modules_alias_line)
        .collect()
}

pub fn resolve_alias(alias_or_name: &str) -> Vec<String> {
    let kdir = get_kernel_release();
    if kdir.is_empty() {
        return vec![alias_or_name.to_string()];
    }

    let mut cache_guard = match get_alias_cache().lock() {
        Ok(g) => g,
        Err(_) => return vec![alias_or_name.to_string()],
    };

    let list = cache_guard.get_or_insert_with(|| load_alias_list(&kdir));
    let input_chars: Vec<char> = alias_or_name.chars().collect();
    let mut matches = Vec::new();

    for (pattern_chars, module_name) in list {
        if wildcard_match(pattern_chars, &input_chars) {
            debug!(
                "[modprobe] Resolved alias {} to module {}",
                alias_or_name, module_name
            );
            matches.push(module_name.clone());
        }
    }

    if matches.is_empty() {
        matches.push(alias_or_name.to_string());
    }
    matches
}

fn process_device_entry(entry: fs::DirEntry) {
    let Ok(ft) = entry.file_type() else {
        return;
    };
    let path = entry.path();
    if ft.is_dir() {
        traverse_and_trigger(&path);
    } else if path.file_name().is_some_and(|name| name == "uevent") {
        let _ = fs::write(&path, "add");
    }
}

fn traverse_and_trigger(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        process_device_entry(entry);
    }
}

pub fn trigger_uevents() {
    debug!("[uevent] Triggering coldplug uevents...");
    let sys_devices = Path::new("/sys/devices");
    if sys_devices.exists() {
        traverse_and_trigger(sys_devices);
    }
}

pub fn start_uevent_listener() {
    debug!("[uevent] Spawning uevent listener thread...");
    thread::spawn(move || {
        debug!("[uevent] Uevent listener thread spawned.");
        if let Err(e) = run_uevent_listener() {
            error!("[uevent] Error in uevent listener: {}", e);
        }
    });
}

fn handle_uevent(uevent: UEvent) {
    // Handle kernel module autoloading
    if uevent.action == ActionType::Add
        && let Some(modalias) = uevent.env.get("MODALIAS")
    {
        debug!("[uevent] Discovered device with modalias: {}", modalias);
        load_module_with_dependencies(modalias);
    }
}

fn is_kernel_uevent_sender(sender: &SocketAddr) -> bool {
    sender.port_number() == KERNEL_NETLINK_PID
}

fn drain_uevent_socket_nonblocking(socket: &mut Socket, buf: &mut [u8]) {
    for _ in 0..MAX_ENOBUFS_DRAIN_PACKETS {
        let mut slice = &mut buf[..];
        match socket.recv_from(&mut slice, libc::MSG_DONTWAIT) {
            Ok((n, sender)) if is_kernel_uevent_sender(&sender) => {
                if let Ok(uevent) = UEvent::from_netlink_packet(&buf[..n]) {
                    handle_uevent(uevent);
                }
            }
            Ok(_) => continue,
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    || e.raw_os_error() == Some(libc::ENOBUFS) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

fn configure_uevent_rcvbuf(socket: &Socket) {
    if setsockopt(socket, sockopt::RcvBufForce, &UEVENT_RCVBUF_SIZE).is_err() {
        let _ = setsockopt(socket, sockopt::RcvBuf, &UEVENT_RCVBUF_SIZE);
    }
}

fn run_uevent_listener() -> Result<(), Box<dyn std::error::Error>> {
    debug!("[uevent] Creating Netlink socket...");
    let mut socket = Socket::new(NETLINK_KOBJECT_UEVENT)?;
    let addr = SocketAddr::new(KERNEL_NETLINK_PID, UEVENT_MULTICAST_GROUP);
    debug!("[uevent] Binding Netlink socket...");
    socket.bind(&addr)?;
    configure_uevent_rcvbuf(&socket);

    info!("[uevent] Netlink uevent listener started successfully.");

    let mut buf = [0u8; UEVENT_RECV_BUF_SIZE];
    loop {
        let mut slice = &mut buf[..];
        let (n, sender) = match socket.recv_from(&mut slice, 0) {
            Ok(res) => res,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                warn!(
                    "[uevent] ENOBUFS: socket buffer overflow detected, draining buffer and rescanning..."
                );
                drain_uevent_socket_nonblocking(&mut socket, &mut buf);
                trigger_uevents();
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if !is_kernel_uevent_sender(&sender) {
            warn!(
                "[uevent] Ignoring non-kernel uevent packet from Netlink PID {}",
                sender.port_number()
            );
            continue;
        }
        match UEvent::from_netlink_packet(&buf[..n]) {
            Ok(uevent) => handle_uevent(uevent),
            Err(e) => {
                warn!("[uevent] Warning: Failed to parse uevent packet: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "trimrouter_test_{}_{}",
                name,
                rand::random::<u64>()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_wildcard_match() {
        let pattern: Vec<char> = "usb:v*p*d*dc*dsc*dp*ic*isc*ip*".chars().collect();
        let input: Vec<char> = "usb:v045Ep00DBd0100dc00dsc00dp00icFFisc00ip00"
            .chars()
            .collect();
        assert!(wildcard_match(&pattern, &input));

        let pattern2: Vec<char> = "crypto-crc32*".chars().collect();
        let input2: Vec<char> = "crypto-crc32c-generic".chars().collect();
        assert!(wildcard_match(&pattern2, &input2));

        let pattern3: Vec<char> = "foo?bar".chars().collect();
        let input3: Vec<char> = "fooxbar".chars().collect();
        assert!(wildcard_match(&pattern3, &input3));
        let input3_fail: Vec<char> = "fooxxbar".chars().collect();
        assert!(!wildcard_match(&pattern3, &input3_fail));
    }

    #[test]
    fn test_dash_underscore_normalization() {
        let temp = TempDir::new("normalization");
        let sub = temp.path.join("kernel");
        fs::create_dir_all(&sub).unwrap();

        // Create files with mixed dashes and underscores
        let file1 = sub.join("foo-bar.ko");
        fs::write(&file1, b"").unwrap();
        let file2 = sub.join("baz_qux.ko");
        fs::write(&file2, b"").unwrap();

        // Check finding by name
        let found1 = find_module_recursive(&temp.path, "foo_bar.ko").unwrap();
        assert_eq!(found1, file1);

        let found2 = find_module_recursive(&temp.path, "baz-qux.ko").unwrap();
        assert_eq!(found2, file2);
    }

    #[test]
    fn test_recursive_dependency_resolution() {
        let temp = TempDir::new("deps");
        let dep_file = temp.path.join("modules.dep");

        // Write a multi-level dependency tree
        let dep_content = "\
kernel/drivers/net/foo.ko: kernel/net/bar.ko\n\
kernel/net/bar.ko: kernel/lib/baz.ko\n\
kernel/lib/baz.ko:\n\
";
        fs::write(&dep_file, dep_content).unwrap();

        let mut resolved = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let dep_map = parse_modules_dep(&dep_file, &temp.path);
        resolve_deps_recursive("foo", &dep_map, &mut resolved, &mut visited);

        assert_eq!(resolved.len(), 3);
        // Resolved in reverse topological order (leafs first)
        assert_eq!(resolved[0].file_name().unwrap().to_str().unwrap(), "baz.ko");
        assert_eq!(resolved[1].file_name().unwrap().to_str().unwrap(), "bar.ko");
        assert_eq!(resolved[2].file_name().unwrap().to_str().unwrap(), "foo.ko");
    }

    #[test]
    fn test_alias_resolution() {
        let temp = TempDir::new("alias");
        let alias_file = temp.path.join("modules.alias");

        let alias_content = "\
alias crc32c crc32c_generic\n\
alias usb:v045Ep* usbnet\n\
";
        fs::write(&alias_file, alias_content).unwrap();

        // Temporarily override the alias lookup path logic by mocking resolve_alias logic
        let test_resolve = |alias: &str| -> String {
            let content = fs::read_to_string(&alias_file).unwrap();
            let input_chars: Vec<char> = alias.chars().collect();
            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[0] == "alias" {
                    let pattern = parts[1];
                    let module_name = parts[2];
                    let pattern_chars: Vec<char> = pattern.chars().collect();
                    if wildcard_match(&pattern_chars, &input_chars) {
                        return module_name.to_string();
                    }
                }
            }
            alias.to_string()
        };

        assert_eq!(test_resolve("crc32c"), "crc32c_generic");
        assert_eq!(test_resolve("usb:v045Ep00DB"), "usbnet");
        assert_eq!(test_resolve("other_mod"), "other_mod");
    }

    #[test]
    fn test_wildcard_match_catastrophic_backtracking_safety() {
        // Adversarial pattern that triggers exponential backtracking in naive recursive algorithms
        let pattern: Vec<char> = "*a*a*a*a*a*a*a*a*b".chars().collect();
        let input: Vec<char> = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".chars().collect();
        assert!(!wildcard_match(&pattern, &input));

        let matching_input: Vec<char> = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab".chars().collect();
        assert!(wildcard_match(&pattern, &matching_input));
    }

    #[test]
    fn test_resolve_deps_recursive_cycle_and_depth_protection() {
        let mut dep_map = HashMap::new();
        // Circular dependency: mod_a -> mod_b -> mod_a
        dep_map.insert(
            "mod-a".to_string(),
            (
                PathBuf::from("/lib/modules/mod-a.ko"),
                vec!["mod-b".to_string()],
            ),
        );
        dep_map.insert(
            "mod-b".to_string(),
            (
                PathBuf::from("/lib/modules/mod-b.ko"),
                vec!["mod-a".to_string()],
            ),
        );

        let mut resolved = Vec::new();
        let mut visited = HashSet::new();
        resolve_deps_recursive("mod_a", &dep_map, &mut resolved, &mut visited);

        // Circular resolution finishes without stack overflow / infinite loop
        assert_eq!(resolved.len(), 2);
    }

    #[test]
    fn test_find_module_file_sanitization() {
        // Paths with traversal, slashes, or null bytes are rejected
        assert_eq!(find_module_file("../etc/passwd"), None);
        assert_eq!(find_module_file("drivers/net/e1000"), None);
        assert_eq!(find_module_file("evil\0module"), None);
        assert_eq!(find_module_file("pci:v00008086d0000100E"), None);
    }

    #[test]
    fn test_parse_modules_alias_line_edge_cases() {
        assert_eq!(parse_modules_alias_line("# This is a comment"), None);
        assert_eq!(parse_modules_alias_line(""), None);
        assert_eq!(parse_modules_alias_line("options e1000 foo=bar"), None);
        assert_eq!(parse_modules_alias_line("alias"), None);
        assert_eq!(
            parse_modules_alias_line("alias pci:v00008086d0000100E*"),
            None
        );

        let parsed = parse_modules_alias_line("alias pci:v00008086* e1000").unwrap();
        let pattern: String = parsed.0.into_iter().collect();
        assert_eq!(pattern, "pci:v00008086*");
        assert_eq!(parsed.1, "e1000");
    }

    #[test]
    fn test_parse_modules_dep_empty_and_missing() {
        let temp_dir =
            std::env::temp_dir().join(format!("kmod_dep_test_{}", rand::random::<u64>()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // Non-existent dep file returns empty map
        let missing_path = temp_dir.join("modules.dep");
        let map = parse_modules_dep(&missing_path, &temp_dir);
        assert!(map.is_empty());

        // Empty file returns empty map
        fs::write(&missing_path, "").unwrap();
        let map = parse_modules_dep(&missing_path, &temp_dir);
        assert!(map.is_empty());

        // Valid dep lines
        let content = "kernel/drivers/net/e1000/e1000.ko: kernel/net/core/netcore.ko\nkernel/net/core/netcore.ko:\n";
        fs::write(&missing_path, content).unwrap();
        let map = parse_modules_dep(&missing_path, &temp_dir);
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("e1000"));
        assert_eq!(map.get("e1000").unwrap().1, vec!["netcore".to_string()]);
        assert!(map.contains_key("netcore"));
        assert!(map.get("netcore").unwrap().1.is_empty());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_handle_uevent_actions() {
        use kobject_uevent::{ActionType, UEvent};
        use std::collections::HashMap;

        // Add action without MODALIAS
        let uevent_no_alias = UEvent {
            action: ActionType::Add,
            devpath: std::path::PathBuf::from("/devices/pci0000:00"),
            subsystem: "pci".to_string(),
            env: HashMap::new(),
            seq: 1,
        };
        handle_uevent(uevent_no_alias);

        // Remove action with MODALIAS (ignored)
        let mut env_remove = HashMap::new();
        env_remove.insert(
            "MODALIAS".to_string(),
            "pci:v00008086d0000100E*".to_string(),
        );
        let uevent_remove = UEvent {
            action: ActionType::Remove,
            devpath: std::path::PathBuf::from("/devices/pci0000:00"),
            subsystem: "pci".to_string(),
            env: env_remove,
            seq: 2,
        };
        handle_uevent(uevent_remove);
    }

    #[test]
    fn test_activate_boot_modules_logs_warning_on_missing_image() {
        crate::logging::init_early_logging();
        activate_boot_modules();
        let logs = crate::logging::get_recent_logs(20, None);
        assert!(
            logs.iter()
                .any(|l| l.contains("boot module activation") || l.contains("No module image")),
            "Expected warning log message captured in ring buffer when modules image is missing"
        );
    }

    #[test]
    fn test_load_single_module_missing_file_assumes_builtin() {
        let res = load_single_module_with_params("nonexistent_test_module_xyz", &[]);
        assert_eq!(res.unwrap(), LoadModuleResult::Loaded);
    }

    #[test]
    fn test_load_module_result_enum_variants() {
        assert_eq!(LoadModuleResult::Loaded, LoadModuleResult::Loaded);
        assert_ne!(LoadModuleResult::Loaded, LoadModuleResult::NoDevice);
    }

    #[test]
    fn test_parse_modules_dep_rejects_path_traversal_and_absolute_paths() {
        let temp_dir = std::env::temp_dir().join(format!(
            "trimrouter_kmod_trav_test_{}",
            rand::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let dep_file = temp_dir.join("modules.dep");
        let content = concat!(
            "kernel/drivers/net/valid.ko:\n",
            "/etc/evil.ko:\n",
            "../../escape.ko:\n",
            "kernel/../../../escape2.ko:\n",
        );
        fs::write(&dep_file, content).unwrap();

        let map = parse_modules_dep(&dep_file, &temp_dir);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("valid"));
        assert!(!map.contains_key("evil"));
        assert!(!map.contains_key("escape"));
        assert!(!map.contains_key("escape2"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_load_resolved_module_paths_returns_false_on_no_device_to_allow_fallback() {
        let unique = rand::random::<u64>();
        let hw_mod = PathBuf::from(format!("kernel/crypto/crc32c_intel_{}.ko", unique));
        let generic_mod = PathBuf::from(format!("kernel/crypto/crc32c_generic_{}.ko", unique));

        let first_ok =
            load_resolved_module_paths_with(&[hw_mod], |_| Ok(LoadModuleResult::NoDevice));
        assert!(
            !first_ok,
            "NoDevice must return false so alias candidate loop continues to fallback driver"
        );

        let fallback_ok =
            load_resolved_module_paths_with(&[generic_mod], |_| Ok(LoadModuleResult::Loaded));
        assert!(fallback_ok);
    }

    #[test]
    fn test_is_kernel_uevent_sender_accepts_only_pid_zero() {
        assert!(is_kernel_uevent_sender(&SocketAddr::new(
            KERNEL_NETLINK_PID,
            UEVENT_MULTICAST_GROUP
        )));
        assert!(!is_kernel_uevent_sender(&SocketAddr::new(
            1,
            UEVENT_MULTICAST_GROUP
        )));
        assert!(!is_kernel_uevent_sender(&SocketAddr::new(4242, 0)));
    }

    #[test]
    fn test_load_module_with_params_rejects_symlink_and_find_skips_symlinks() {
        let dir = TempDir::new("kmod_symlink");
        let real_file = dir.path.join("real.ko");
        let link_file = dir.path.join("evil.ko");
        fs::write(&real_file, b"not-a-real-elf").unwrap();
        std::os::unix::fs::symlink(&real_file, &link_file).unwrap();

        // Recursive finder skips symlinked .ko files
        assert_eq!(find_module_recursive(&dir.path, "evil.ko"), None);
        assert_eq!(
            find_module_recursive(&dir.path, "real.ko"),
            Some(real_file.clone())
        );

        // Direct open with O_NOFOLLOW rejects symlinks with ELOOP
        let err = load_module_with_params(&link_file, &[]).expect_err("symlink must be rejected");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    }
}
