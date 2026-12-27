use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
use std::fs;

unsafe extern "C" {
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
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
    }
    let _ = fs::create_dir_all(run_dir);
    let _ = fs::write("/proc/sys/kernel/printk", b"1\n");
}
