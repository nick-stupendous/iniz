use std::ffi::{CString, c_char, c_int, c_long, c_ulong, c_void};
use std::fs;
use std::path::Path;

const CLOCK_MONOTONIC: c_int = 1;
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup/iniz";

#[repr(C)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

unsafe extern "C" {
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
}

pub fn mono_ms() -> u64 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 {
            return (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000;
        }
    }
    0
}

fn is_mounted(target: &str) -> bool {
    fs::read_to_string("/proc/mounts")
        .map(|s| s.lines().any(|l| l.split_whitespace().nth(1) == Some(target)))
        .unwrap_or(false)
}

fn mount_if_missing(src: &str, target: &str, fstype: &str) {
    if is_mounted(target) {
        return;
    }
    let _ = fs::create_dir_all(target);
    if let (Ok(s), Ok(t), Ok(f)) = (
        CString::new(src),
        CString::new(target),
        CString::new(fstype),
    ) {
        unsafe {
            mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), 0, std::ptr::null());
        }
    }
}

pub fn early_init(run_dir: &str) {
    if std::process::id() == 1 {
        mount_if_missing("proc", "/proc", "proc");
        mount_if_missing("devtmpfs", "/dev", "devtmpfs");
        mount_if_missing("sysfs", "/sys", "sysfs");
        mount_if_missing("tmpfs", "/run", "tmpfs");
        mount_if_missing("cgroup2", "/sys/fs/cgroup", "cgroup2");
        let _ = fs::create_dir_all(CGROUP_ROOT);
    }
    let _ = fs::create_dir_all(run_dir);
}

pub fn cgroup_attach(service: &str, pid: u32) {
    if std::process::id() != 1 {
        return;
    }
    let cg = Path::new(CGROUP_ROOT).join(service);
    if fs::create_dir_all(&cg).is_ok() {
        let _ = fs::write(cg.join("cgroup.procs"), format!("{pid}\n"));
    }
}

pub fn cgroup_kill(service: &str) -> bool {
    if std::process::id() != 1 {
        return false;
    }
    let kill_file = Path::new(CGROUP_ROOT).join(service).join("cgroup.kill");
    fs::write(kill_file, b"1\n").is_ok()
}
