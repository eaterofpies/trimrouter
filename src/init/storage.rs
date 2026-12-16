use super::system::MountOps;
use crate::error::RouterError;
use log::{debug, info, warn};
use nix::mount::MsFlags;
use std::fs::{self, DirEntry, File, OpenOptions};
use std::io::{Error as IoError, Seek, SeekFrom};
use std::os::unix::io::{AsFd, AsRawFd};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const BOOT_MOUNT_POINT: &str = "/boot";
const BOOT_MOUNT_TIMEOUT: Duration = Duration::from_secs(15);
const BOOT_MOUNT_POLL_INTERVAL: Duration = Duration::from_millis(100);

// MBR Layout Constants
const MBR_SECTOR_SIZE: usize = 512;
const MBR_PART_TYPE_FAT32_LBA: u8 = 0x0C;
const MBR_PART_TYPE_GPT_PROTECTIVE: u8 = 0xEE;
const MIN_LOG_PARTITION_SECTORS: u64 = 2048; // 1 MiB minimum usable FAT32 log partition

// Device node polling constants
const DEV_NODE_POLL_RETRIES: u32 = 50;
const DEV_NODE_POLL_INTERVAL: Duration = Duration::from_millis(100);

fn get_partition_sectors(p2_name: &str) -> Result<u64, RouterError> {
    let size_path = format!("/sys/class/block/{}/size", p2_name);
    let size_str = fs::read_to_string(&size_path)
        .map_err(|e| RouterError::Generic(format!("Failed to read {}: {}", size_path, e)))?;
    let sectors = size_str
        .trim()
        .parse::<u64>()
        .map_err(|e| RouterError::Generic(format!("Failed to parse partition sectors: {}", e)))?;
    Ok(sectors)
}

fn reread_partition_table<F: AsFd>(fd: &F) {
    #[cfg(target_env = "musl")]
    const BLKRRPART: libc::c_int = 0x125F;
    #[cfg(not(target_env = "musl"))]
    const BLKRRPART: libc::c_ulong = 0x125F;

    unsafe {
        let res = libc::ioctl(fd.as_fd().as_raw_fd(), BLKRRPART);
        if res < 0 {
            let err = IoError::last_os_error();
            warn!(
                "[init] BLKRRPART ioctl failed: {}. Partition table changes might require a reboot.",
                err
            );
        } else {
            debug!("[init] BLKRRPART ioctl succeeded.");
        }
    }
}

pub fn calculate_p2_layout(
    p1_starting_lba: u32,
    p1_sectors: u32,
    disk_sectors: u64,
) -> Result<(u32, u32), RouterError> {
    if p1_starting_lba == 0 {
        return Err(RouterError::Generic(
            "Boot partition 1 has invalid starting LBA 0".to_string(),
        ));
    }
    if p1_sectors == 0 {
        return Err(RouterError::Generic(
            "Boot partition 1 has zero sectors".to_string(),
        ));
    }
    let start_sector = (p1_starting_lba as u64).saturating_add(p1_sectors as u64);
    if start_sector >= disk_sectors {
        return Err(RouterError::Generic(format!(
            "Disk is too small for log partition (size: {} sectors, required > {} sectors)",
            disk_sectors, start_sector
        )));
    }
    let p2_sectors = disk_sectors - start_sector;
    if p2_sectors < MIN_LOG_PARTITION_SECTORS {
        return Err(RouterError::Generic(format!(
            "Remaining space for log partition is too small ({} sectors, minimum required: {} sectors)",
            p2_sectors, MIN_LOG_PARTITION_SECTORS
        )));
    }
    let p2_lba = u32::try_from(start_sector).map_err(|_| {
        RouterError::Generic("Starting sector exceeds 32-bit MBR LBA limit".to_string())
    })?;
    let p2_len = (p2_sectors.min(u32::MAX as u64)) as u32;
    Ok((p2_lba, p2_len))
}

fn validate_mbr_for_p2(mbr: &mbrman::MBR, disk_sectors: u64) -> Result<(u32, u32), RouterError> {
    if (1..=4).any(|idx| mbr[idx].sys == MBR_PART_TYPE_GPT_PROTECTIVE) {
        return Err(RouterError::Generic(
            "Refusing to modify GPT protective MBR partition table".to_string(),
        ));
    }

    if mbr[2].sectors != 0 || mbr[2].sys != 0 {
        return Err(RouterError::Generic(format!(
            "Refusing to overwrite existing MBR partition 2 (type=0x{:02X}, lba={}, sectors={})",
            mbr[2].sys, mbr[2].starting_lba, mbr[2].sectors
        )));
    }

    let (p2_lba, p2_len) = calculate_p2_layout(mbr[1].starting_lba, mbr[1].sectors, disk_sectors)?;
    let p2_start = p2_lba as u64;
    let p2_end = p2_start.saturating_add(p2_len as u64);

    for idx in [3usize, 4usize] {
        let entry = &mbr[idx];
        if entry.sectors == 0 {
            continue;
        }
        let entry_start = entry.starting_lba as u64;
        let entry_end = entry_start.saturating_add(entry.sectors as u64);
        if p2_start < entry_end && entry_start < p2_end {
            return Err(RouterError::Generic(format!(
                "Refusing to create MBR partition 2 ({}..{}): overlaps existing partition {} ({}..{})",
                p2_start, p2_end, idx, entry_start, entry_end
            )));
        }
    }

    Ok((p2_lba, p2_len))
}

pub fn derive_p2_device_name(boot_dev: &str) -> Result<String, RouterError> {
    let p1_name = Path::new(boot_dev)
        .file_name()
        .ok_or_else(|| RouterError::Generic("Invalid boot device path".to_string()))?
        .to_str()
        .ok_or_else(|| RouterError::Generic("Non-UTF8 boot device path".to_string()))?;

    if p1_name.ends_with('1') {
        let mut s = p1_name.to_string();
        s.pop();
        s.push('2');
        Ok(format!("/dev/{}", s))
    } else {
        Err(RouterError::Generic(format!(
            "Boot partition name {} does not end with 1",
            boot_dev
        )))
    }
}

fn write_mbr_partition_2(parent_disk: &str) -> Result<(), RouterError> {
    let disk_name = Path::new(parent_disk)
        .file_name()
        .ok_or_else(|| RouterError::Generic("Invalid parent disk path".to_string()))?
        .to_str()
        .ok_or_else(|| RouterError::Generic("Non-UTF8 parent disk path".to_string()))?;

    let disk_sectors = get_partition_sectors(disk_name)?;

    let mut disk_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(parent_disk)
        .map_err(|e| {
            RouterError::Generic(format!(
                "Failed to open {} for MBR write: {}",
                parent_disk, e
            ))
        })?;

    let mut mbr = mbrman::MBR::read_from(&mut disk_file, MBR_SECTOR_SIZE as u32)
        .map_err(|e| RouterError::Generic(format!("Failed to read MBR: {:?}", e)))?;

    let (p2_lba, p2_len) = validate_mbr_for_p2(&mbr, disk_sectors)?;

    mbr[2] = mbrman::MBRPartitionEntry {
        boot: mbrman::BOOT_INACTIVE,
        first_chs: mbrman::CHS::empty(),
        sys: MBR_PART_TYPE_FAT32_LBA,
        last_chs: mbrman::CHS::empty(),
        starting_lba: p2_lba,
        sectors: p2_len,
    };

    disk_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| RouterError::Generic(format!("Failed to seek MBR: {}", e)))?;

    mbr.write_into(&mut disk_file)
        .map_err(|e| RouterError::Generic(format!("Failed to write MBR: {:?}", e)))?;

    disk_file
        .sync_all()
        .map_err(|e| RouterError::Generic(format!("Failed to flush MBR: {}", e)))?;

    info!("[init] MBR partition 2 entry written. Rereading partition table...");
    reread_partition_table(&disk_file);
    Ok(())
}

fn format_partition_as_fat32(p2_dev: &str) -> Result<(), RouterError> {
    let mut p2_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(p2_dev)
        .map_err(|e| {
            RouterError::Generic(format!(
                "Failed to open partition {} for formatting: {}",
                p2_dev, e
            ))
        })?;

    debug!("[init] Formatting {} using fatfs crate...", p2_dev);

    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .volume_label(*b"SYSTEM_LOG ");

    fatfs::format_volume(&mut p2_file, options)
        .map_err(|e| RouterError::Generic(format!("fatfs format failed: {}", e)))?;

    p2_file
        .sync_all()
        .map_err(|e| RouterError::Generic(format!("Failed to flush partition: {}", e)))?;

    info!(
        "[init] Partition {} formatted successfully using fatfs.",
        p2_dev
    );
    Ok(())
}

fn check_partition_entry(entry: DirEntry) -> Result<Option<(String, String)>, RouterError> {
    let name = entry.file_name().into_string().unwrap_or_default();
    if name.is_empty() {
        return Ok(None);
    }

    let block_dir = "/sys/class/block";
    let partition_file = format!("{}/{}/partition", block_dir, name);
    if !Path::new(&partition_file).exists() {
        return Ok(None);
    }

    let dev_path = format!("/dev/{}", name);
    let mut file = match File::open(&dev_path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };

    let fs = match fatfs::FileSystem::new(&mut file, fatfs::FsOptions::new()) {
        Ok(fs) => fs,
        Err(_) => return Ok(None),
    };

    let label = fs.volume_label();
    if label.trim() != "TRIMROUTER" {
        return Ok(None);
    }

    let path_to_canon = format!("{}/{}", block_dir, name);
    let canon_path = fs::canonicalize(&path_to_canon)?;
    let parent_path = canon_path
        .parent()
        .ok_or_else(|| RouterError::Generic("No parent directory".to_string()))?;
    let parent_name_os = parent_path
        .file_name()
        .ok_or_else(|| RouterError::Generic("No file name for parent directory".to_string()))?;
    let parent_name = parent_name_os.to_string_lossy().into_owned();
    let parent_disk_path = format!("/dev/{}", parent_name);

    info!(
        "[init] Found boot partition at {} on parent disk {}",
        dev_path, parent_disk_path
    );
    Ok(Some((dev_path, parent_disk_path)))
}

pub fn find_boot_partition() -> Result<(String, String), RouterError> {
    let block_dir = "/sys/class/block";
    let entries = fs::read_dir(block_dir)
        .map_err(|e| RouterError::Generic(format!("Failed to read {}: {}", block_dir, e)))?;

    for entry in entries {
        let entry = entry?;
        if let Some(res) = check_partition_entry(entry)? {
            return Ok(res);
        }
    }

    Err(RouterError::Generic(
        "Could not find boot partition with TRIMROUTER label".to_string(),
    ))
}

pub fn ensure_log_partition_in_mbr(boot_dev: &str, parent_disk: &str) -> Result<(), RouterError> {
    let p2_dev_path = derive_p2_device_name(boot_dev)?;
    let p2_name = Path::new(&p2_dev_path)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RouterError::Generic("Invalid partition 2 device name".to_string()))?;

    let p2_sys_path = format!("/sys/class/block/{}", p2_name);

    if !Path::new(&p2_sys_path).exists() {
        info!("[init] Partition 2 does not exist in MBR. Creating partition entry...");
        write_mbr_partition_2(parent_disk)?;

        let mut found = false;
        for _ in 0..DEV_NODE_POLL_RETRIES {
            if Path::new(&p2_dev_path).exists() {
                found = true;
                break;
            }
            thread::sleep(DEV_NODE_POLL_INTERVAL);
        }
        if !found {
            return Err(RouterError::Generic(format!(
                "Kernel did not create device node {} after partition table update",
                p2_dev_path
            )));
        }
    }
    Ok(())
}

pub fn wait_for_boot_partition() -> Result<(String, String), RouterError> {
    let start = Instant::now();
    info!("[init] Waiting for boot partition to become available...");

    while start.elapsed() < BOOT_MOUNT_TIMEOUT {
        if let Ok(res) = find_boot_partition() {
            return Ok(res);
        }
        thread::sleep(BOOT_MOUNT_POLL_INTERVAL);
    }

    Err(RouterError::from(
        "Timeout reached. Could not find boot partition with label TRIMROUTER.",
    ))
}

pub fn mount_boot_partition<S: MountOps>(sys: &S, boot_dev: &str) -> Result<(), RouterError> {
    if let Err(e) = fs::create_dir_all(BOOT_MOUNT_POINT) {
        warn!(
            "[init] Warning: failed to create {} directory: {}",
            BOOT_MOUNT_POINT, e
        );
    }

    sys.mount(
        Some(boot_dev),
        BOOT_MOUNT_POINT,
        "vfat",
        MsFlags::MS_RDONLY,
        None,
    )
    .map_err(|e| RouterError::Generic(format!("Failed to mount boot partition: {}", e)))?;

    info!(
        "[init] Successfully mounted {} on {} as read-only.",
        boot_dev, BOOT_MOUNT_POINT
    );
    Ok(())
}

fn partition_has_valid_fat(p2_dev: &str) -> Result<bool, RouterError> {
    let mut file = File::open(p2_dev).map_err(|e| {
        RouterError::Generic(format!(
            "Failed to open partition {} to inspect filesystem: {}",
            p2_dev, e
        ))
    })?;
    Ok(fatfs::FileSystem::new(&mut file, fatfs::FsOptions::new()).is_ok())
}

fn mount_or_format_log_partition<S: MountOps>(
    sys: &S,
    p2_dev_path: &str,
) -> Result<(), RouterError> {
    let first_err = match sys.mount(
        Some(p2_dev_path),
        "/var/log",
        "vfat",
        MsFlags::empty(),
        None,
    ) {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };

    if first_err != nix::Error::EINVAL {
        return Err(RouterError::Generic(format!(
            "Failed to mount log partition {}: {} (refusing to format on non-EINVAL error)",
            p2_dev_path, first_err
        )));
    }

    if partition_has_valid_fat(p2_dev_path)? {
        return Err(RouterError::Generic(format!(
            "Mount of {} failed with EINVAL despite valid FAT header (refusing to format)",
            p2_dev_path
        )));
    }

    warn!(
        "[init] Log partition {} appears unformatted ({}). Formatting as FAT32 and retrying...",
        p2_dev_path, first_err
    );
    format_partition_as_fat32(p2_dev_path)?;

    sys.mount(
        Some(p2_dev_path),
        "/var/log",
        "vfat",
        MsFlags::empty(),
        None,
    )
    .map_err(|e| {
        RouterError::Generic(format!(
            "Failed to mount log partition after formatting: {}",
            e
        ))
    })
}

pub fn setup_log_partition<S: MountOps>(
    sys: &S,
    boot_dev: &str,
    _parent_disk: &str,
) -> Result<(), RouterError> {
    let p2_dev_path = derive_p2_device_name(boot_dev)?;

    if let Err(e) = fs::create_dir_all("/var/log") {
        warn!("[init] Warning: failed to create /var/log: {}", e);
    }

    mount_or_format_log_partition(sys, &p2_dev_path)?;

    info!("[init] Log partition mounted successfully on /var/log.");
    // Reopen active log file immediately now that /var/log partition is mounted
    crate::logging::get_logger()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .open_log_file();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_p2_layout_valid() {
        let p1_start = 2048;
        let p1_sectors = 204800; // 100 MiB
        let disk_sectors = 2097152; // 1 GiB

        let (p2_start, p2_len) = calculate_p2_layout(p1_start, p1_sectors, disk_sectors).unwrap();
        assert_eq!(p2_start, 206848);
        assert_eq!(p2_len, 2097152 - 206848);
    }

    #[test]
    fn test_calculate_p2_layout_disk_too_small() {
        let p1_start = 2048;
        let p1_sectors = 204800;
        let disk_sectors = 200000; // Smaller than p1 start + sectors

        let res = calculate_p2_layout(p1_start, p1_sectors, disk_sectors);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Disk is too small"));
    }

    #[test]
    fn test_calculate_p2_layout_zero_p1_sectors() {
        let res = calculate_p2_layout(2048, 0, 1000000);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("zero sectors"));
    }

    #[test]
    fn test_calculate_p2_layout_overflow_protection() {
        let p1_start = u32::MAX - 10;
        let p1_sectors = 20;
        let disk_sectors = (u32::MAX as u64) + MIN_LOG_PARTITION_SECTORS + 100;

        let res = calculate_p2_layout(p1_start, p1_sectors, disk_sectors);
        assert!(res.is_err());
        assert!(
            res.unwrap_err()
                .to_string()
                .contains("exceeds 32-bit MBR LBA limit")
        );
    }

    #[test]
    fn test_calculate_p2_layout_rejects_zero_p1_start() {
        let res = calculate_p2_layout(0, 204800, 2_097_152);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("starting LBA 0"));
    }

    #[test]
    fn test_calculate_p2_layout_rejects_too_few_remaining_sectors() {
        let p1_start = 2048;
        let p1_sectors = 204800;
        let disk_sectors = (p1_start as u64) + (p1_sectors as u64) + MIN_LOG_PARTITION_SECTORS - 1;

        let res = calculate_p2_layout(p1_start, p1_sectors, disk_sectors);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("too small"));
    }

    fn make_test_mbr_with_p1(p1_start: u32, p1_sectors: u32, p1_sys: u8) -> mbrman::MBR {
        let mut mbr = mbrman::MBR::new_from(
            &mut std::io::Cursor::new(vec![0u8; MBR_SECTOR_SIZE]),
            MBR_SECTOR_SIZE as u32,
            [0x11, 0x22, 0x33, 0x44],
        )
        .unwrap();
        mbr[1] = mbrman::MBRPartitionEntry {
            boot: mbrman::BOOT_ACTIVE,
            first_chs: mbrman::CHS::empty(),
            sys: p1_sys,
            last_chs: mbrman::CHS::empty(),
            starting_lba: p1_start,
            sectors: p1_sectors,
        };
        mbr
    }

    #[test]
    fn test_validate_mbr_for_p2_valid() {
        let mbr = make_test_mbr_with_p1(2048, 204800, MBR_PART_TYPE_FAT32_LBA);
        let (p2_lba, p2_len) = validate_mbr_for_p2(&mbr, 524_288).unwrap();
        assert_eq!(p2_lba, 206_848);
        assert_eq!(p2_len, 524_288 - 206_848);
    }

    #[test]
    fn test_validate_mbr_for_p2_rejects_gpt_protective_mbr() {
        let mbr = make_test_mbr_with_p1(1, 524_287, MBR_PART_TYPE_GPT_PROTECTIVE);
        let err = validate_mbr_for_p2(&mbr, 524_288).unwrap_err();
        assert!(err.to_string().contains("GPT protective MBR"));
    }

    #[test]
    fn test_validate_mbr_for_p2_rejects_existing_p2() {
        let mut mbr = make_test_mbr_with_p1(2048, 204800, MBR_PART_TYPE_FAT32_LBA);
        mbr[2] = mbrman::MBRPartitionEntry {
            boot: mbrman::BOOT_INACTIVE,
            first_chs: mbrman::CHS::empty(),
            sys: 0x83,
            last_chs: mbrman::CHS::empty(),
            starting_lba: 206_848,
            sectors: 100_000,
        };
        let err = validate_mbr_for_p2(&mbr, 524_288).unwrap_err();
        assert!(err.to_string().contains("existing MBR partition 2"));
    }

    #[test]
    fn test_validate_mbr_for_p2_rejects_overlap_with_p3_or_p4() {
        let mut mbr = make_test_mbr_with_p1(2048, 204800, MBR_PART_TYPE_FAT32_LBA);
        mbr[3] = mbrman::MBRPartitionEntry {
            boot: mbrman::BOOT_INACTIVE,
            first_chs: mbrman::CHS::empty(),
            sys: 0x83,
            last_chs: mbrman::CHS::empty(),
            starting_lba: 400_000,
            sectors: 100_000,
        };
        let err = validate_mbr_for_p2(&mbr, 524_288).unwrap_err();
        assert!(err.to_string().contains("overlaps existing partition 3"));

        mbr[3] = mbrman::MBRPartitionEntry::empty();
        mbr[4] = mbrman::MBRPartitionEntry {
            boot: mbrman::BOOT_INACTIVE,
            first_chs: mbrman::CHS::empty(),
            sys: 0x83,
            last_chs: mbrman::CHS::empty(),
            starting_lba: 300_000,
            sectors: 50_000,
        };
        let err = validate_mbr_for_p2(&mbr, 524_288).unwrap_err();
        assert!(err.to_string().contains("overlaps existing partition 4"));
    }

    #[test]
    fn test_derive_p2_device_name() {
        assert_eq!(
            derive_p2_device_name("/dev/sda1").unwrap(),
            "/dev/sda2".to_string()
        );
        assert_eq!(
            derive_p2_device_name("/dev/vda1").unwrap(),
            "/dev/vda2".to_string()
        );
        assert_eq!(
            derive_p2_device_name("/dev/mmcblk0p1").unwrap(),
            "/dev/mmcblk0p2".to_string()
        );
        assert_eq!(
            derive_p2_device_name("/dev/nvme0n1p1").unwrap(),
            "/dev/nvme0n1p2".to_string()
        );

        assert!(derive_p2_device_name("/dev/sda").is_err());
        assert!(derive_p2_device_name("/dev/sda2").is_err());
    }

    #[test]
    fn test_mount_boot_partition_mock() {
        let sys = crate::init::system::mock::MockSystem::new();
        let res = mount_boot_partition(&sys, "/dev/vda1");
        assert!(res.is_ok());

        let calls = sys.mount_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].source.as_deref(), Some("/dev/vda1"));
        assert_eq!(calls[0].target, "/boot");
        assert_eq!(calls[0].fstype, "vfat");
        assert_eq!(calls[0].flags, nix::mount::MsFlags::MS_RDONLY);
    }

    #[test]
    fn test_setup_log_partition_mock() {
        let sys = crate::init::system::mock::MockSystem::new();
        let res = setup_log_partition(&sys, "/dev/vda1", "/dev/vda");
        assert!(res.is_ok());

        let calls = sys.mount_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].source.as_deref(), Some("/dev/vda2"));
        assert_eq!(calls[0].target, "/var/log");
        assert_eq!(calls[0].fstype, "vfat");
    }

    #[test]
    fn test_mount_or_format_refuses_format_on_non_einval_error() {
        let temp_path = std::env::temp_dir().join(format!(
            "trimrouter_p2_non_einval_{}.img",
            rand::random::<u64>()
        ));
        let img_size = (MIN_LOG_PARTITION_SECTORS as usize) * MBR_SECTOR_SIZE;
        fs::write(&temp_path, vec![0u8; img_size]).unwrap();

        let sys = crate::init::system::mock::MockSystem::new();
        sys.mount_results.lock().unwrap().push(Err(nix::Error::EIO));

        let err = mount_or_format_log_partition(&sys, temp_path.to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("non-EINVAL"));
        assert_eq!(sys.mount_calls.lock().unwrap().len(), 1);
        assert!(!partition_has_valid_fat(temp_path.to_str().unwrap()).unwrap());

        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn test_mount_or_format_formats_unformatted_partition_on_einval() {
        let temp_path = std::env::temp_dir().join(format!(
            "trimrouter_p2_unformatted_{}.img",
            rand::random::<u64>()
        ));
        let img_size = 16 * 1024 * 1024; // 16 MiB (matches test disk image P2 size)
        let f = File::create(&temp_path).unwrap();
        f.set_len(img_size).unwrap();
        drop(f);

        let sys = crate::init::system::mock::MockSystem::new();
        {
            let mut results = sys.mount_results.lock().unwrap();
            results.push(Err(nix::Error::EINVAL));
            results.push(Ok(()));
        }

        mount_or_format_log_partition(&sys, temp_path.to_str().unwrap()).unwrap();
        assert_eq!(sys.mount_calls.lock().unwrap().len(), 2);
        assert!(partition_has_valid_fat(temp_path.to_str().unwrap()).unwrap());

        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn test_mount_or_format_refuses_format_when_valid_fat_exists() {
        let temp_path = std::env::temp_dir().join(format!(
            "trimrouter_p2_valid_fat_{}.img",
            rand::random::<u64>()
        ));
        let img_size = 16 * 1024 * 1024;
        let f = File::create(&temp_path).unwrap();
        f.set_len(img_size).unwrap();
        drop(f);

        format_partition_as_fat32(temp_path.to_str().unwrap()).unwrap();
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&temp_path)
                .unwrap();
            let fs_vol = fatfs::FileSystem::new(&mut file, fatfs::FsOptions::new()).unwrap();
            let mut sentinel = fs_vol.root_dir().create_file("SENTINEL.TXT").unwrap();
            std::io::Write::write_all(&mut sentinel, b"keep-me").unwrap();
        }

        let sys = crate::init::system::mock::MockSystem::new();
        sys.mount_results
            .lock()
            .unwrap()
            .push(Err(nix::Error::EINVAL));

        let err = mount_or_format_log_partition(&sys, temp_path.to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("valid FAT header"));
        assert_eq!(sys.mount_calls.lock().unwrap().len(), 1);

        let mut file = File::open(&temp_path).unwrap();
        let fs_vol = fatfs::FileSystem::new(&mut file, fatfs::FsOptions::new()).unwrap();
        let mut sentinel = fs_vol.root_dir().open_file("SENTINEL.TXT").unwrap();
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut sentinel, &mut buf).unwrap();
        assert_eq!(buf, "keep-me");

        let _ = fs::remove_file(&temp_path);
    }
}
