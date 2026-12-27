use std::fs;

pub fn early_init(run_dir: &str) {
    let _ = fs::create_dir_all(run_dir);
    let _ = fs::write("/proc/sys/kernel/printk", b"1\n");
}
