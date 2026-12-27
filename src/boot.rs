use std::ffi::{CString, c_char, c_int, c_long, c_ulong, c_void};
use std::fs;

const CLOCK_MONOTONIC: c_int = 1;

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

fn mount_fs(src: &str, target: &str, fstype: &str) {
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
        mount_fs("devtmpfs", "/dev", "devtmpfs");
        mount_fs("proc", "/proc", "proc");
        mount_fs("sysfs", "/sys", "sysfs");
        mount_fs("tmpfs", "/run", "tmpfs");
    }
    let _ = fs::create_dir_all(run_dir);
    let _ = fs::write("/proc/sys/kernel/printk", b"1\n");
}
