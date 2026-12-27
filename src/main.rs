mod boot;

use std::collections::HashMap;
use std::env;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs::{self, OpenOptions};
use std::mem;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const SIGINT: c_int = 2;
const SIGKILL: c_int = 9;
const SIGTERM: c_int = 15;
const SIGCHLD: c_int = 17;
const SIG_BLOCK: c_int = 0;
const EPOLLIN: u32 = 0x001;
const EPOLL_CTL_ADD: c_int = 1;
const SFD_NONBLOCK: c_int = 0o0004000;
const SFD_CLOEXEC: c_int = 0o2000000;
const EPOLL_CLOEXEC: c_int = 0o2000000;
const IN_NONBLOCK: c_int = 0o0004000;
const IN_CLOEXEC: c_int = 0o2000000;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const WNOHANG: c_int = 1;
const MAX_BACKOFF_MS: u64 = 10_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    val: [u64; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[repr(C)]
struct SignalfdSiginfo {
    ssi_signo: u32,
    _pad: [u8; 124],
}

#[repr(C)]
struct InotifyEvent {
    wd: c_int,
    mask: u32,
    cookie: u32,
    len: u32,
}

unsafe extern "C" {
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    fn epoll_create1(flags: c_int) -> c_int;
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    fn epoll_wait(epfd: c_int, events: *mut EpollEvent, maxevents: c_int, timeout: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn killpg(pgrp: c_int, sig: c_int) -> c_int;
}

struct Sv {
    name: String,
    dir: PathBuf,
    pgid: Option<c_int>,
    removed: bool,
    failures: u32,
    restart_at: Option<Instant>,
}

fn is_exec(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn exit_code(raw_status: c_int) -> i32 {
    if (raw_status & 0x7f) == 0 {
        (raw_status >> 8) & 0xff
    } else {
        128 + (raw_status & 0x7f)
    }
}

fn build_cmd(bin: &Path, log_file: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::null()).process_group(0);
    if let Ok(out) = OpenOptions::new().create(true).append(true).open(log_file) {
        if let Ok(err) = out.try_clone() {
            cmd.stdout(Stdio::from(out)).stderr(Stdio::from(err));
        }
    }
    cmd
}

fn start_sv(idx: usize, svs: &mut [Sv], pids: &mut HashMap<c_int, usize>, log_dir: &Path) {
    let run_file = svs[idx].dir.join("run");
    if !is_exec(&run_file) {
        return;
    }
    let log_file = log_dir.join(format!("{}.log", svs[idx].name));
    if let Ok(child) = build_cmd(&run_file, &log_file).spawn() {
        let pid = child.id() as c_int;
        svs[idx].pgid = Some(pid);
        svs[idx].restart_at = None;
        pids.insert(pid, idx);
    }
}

fn register_dir(dir: &Path, svs: &mut Vec<Sv>, pids: &mut HashMap<c_int, usize>, log_dir: &Path) {
    let Some(name) = dir.file_name().map(|s| s.to_string_lossy().into_owned()) else {
        return;
    };
    let run_file = dir.join("run");
    if !is_exec(&run_file) || dir.join("down").exists() {
        return;
    }
    if dir.join("once").exists() {
        let _ = build_cmd(&run_file, &log_dir.join(format!("{name}.log"))).status();
        return;
    }
    if let Some(pos) = svs.iter().position(|s| s.name == name) {
        svs[pos].removed = false;
        svs[pos].dir = dir.to_path_buf();
        if svs[pos].pgid.is_none() && svs[pos].restart_at.is_none() {
            start_sv(pos, svs, pids, log_dir);
        }
        return;
    }
    let idx = svs.len();
    svs.push(Sv {
        name,
        dir: dir.to_path_buf(),
        pgid: None,
        removed: false,
        failures: 0,
        restart_at: None,
    });
    start_sv(idx, svs, pids, log_dir);
}

fn reap(svs: &mut [Sv], pids: &mut HashMap<c_int, usize>, log_dir: &Path, stopping: bool) {
    let mut st = 0;
    loop {
        let pid = unsafe { waitpid(-1, &mut st, WNOHANG) };
        if pid <= 0 {
            break;
        }
        if let Some(idx) = pids.remove(&pid) {
            svs[idx].pgid = None;
            let finish = svs[idx].dir.join("finish");
            if is_exec(&finish) {
                let log_file = log_dir.join(format!("{}.log", svs[idx].name));
                let _ = build_cmd(&finish, &log_file)
                    .arg(exit_code(st).to_string())
                    .status();
            }
            if !stopping && !svs[idx].removed {
                let shift = svs[idx].failures.min(6);
                let delay = (250u64 << shift).min(MAX_BACKOFF_MS);
                svs[idx].failures = svs[idx].failures.saturating_add(1);
                svs[idx].restart_at = Some(Instant::now() + Duration::from_millis(delay));
            }
        }
    }
}

fn handle_inotify(
    ifd: c_int,
    sv_dir: &Path,
    log_dir: &Path,
    svs: &mut Vec<Sv>,
    pids: &mut HashMap<c_int, usize>,
) {
    let mut buf = [0u8; 4096];
    let hdr_sz = mem::size_of::<InotifyEvent>();
    loop {
        let n = unsafe { read(ifd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + hdr_sz <= n as usize {
            let ev = unsafe { &*(buf.as_ptr().add(off) as *const InotifyEvent) };
            let name_off = off + hdr_sz;
            let next_off = name_off + ev.len as usize;
            if ev.len > 0 && next_off <= n as usize {
                if let Ok(cstr) = CStr::from_bytes_until_nul(&buf[name_off..next_off]) {
                    let name = cstr.to_string_lossy();
                    if (ev.mask & (IN_CREATE | IN_MOVED_TO)) != 0 {
                        register_dir(&sv_dir.join(name.as_ref()), svs, pids, log_dir);
                    } else if (ev.mask & (IN_DELETE | IN_MOVED_FROM)) != 0 {
                        if let Some(s) = svs.iter_mut().find(|s| s.name == name.as_ref()) {
                            s.removed = true;
                            s.restart_at = None;
                            if let Some(pgid) = s.pgid {
                                unsafe {
                                    killpg(pgid, SIGTERM);
                                }
                            }
                        }
                    }
                }
            }
            off = next_off;
        }
    }
}

fn next_timeout(svs: &[Sv]) -> c_int {
    let now = Instant::now();
    svs.iter()
        .filter_map(|s| s.restart_at.map(|at| at.saturating_duration_since(now)))
        .min()
        .map(|d| d.as_millis().min(i32::MAX as u128) as c_int)
        .unwrap_or(-1)
}

fn stop_all(svs: &mut [Sv], pids: &mut HashMap<c_int, usize>, log_dir: &Path) {
    for s in svs.iter() {
        if let Some(pgid) = s.pgid {
            unsafe {
                killpg(pgid, SIGTERM);
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pids.is_empty() && Instant::now() < deadline {
        reap(svs, pids, log_dir, true);
        thread::sleep(Duration::from_millis(50));
    }
    for s in svs.iter() {
        if let Some(pgid) = s.pgid {
            unsafe {
                killpg(pgid, SIGKILL);
            }
        }
    }
    reap(svs, pids, log_dir, true);
}

fn run_ctl(args: &[String]) {
    if args.len() < 3 {
        eprintln!("usage: inizctl <enable|disable|status> <sv> [base_dir]");
        std::process::exit(1);
    }
    let cmd = args[1].as_str();
    let name = args[2].as_str();
    let base = PathBuf::from(args.get(3).map(String::as_str).unwrap_or("/var"));
    let avail = base.join("sv").join(name);
    let active = base.join("service").join(name);
    let _ = fs::create_dir_all(base.join("service"));

    match cmd {
        "enable" => {
            if !is_exec(&avail.join("run")) {
                eprintln!("missing executable: {}", avail.join("run").display());
                std::process::exit(1);
            }
            let _ = fs::remove_file(&active);
            symlink(&avail, &active).expect("symlink service");
            println!("enabled {name}");
        }
        "disable" => {
            let _ = fs::remove_file(&active);
            println!("disabled {name}");
        }
        "status" => {
            let state = if !active.exists() {
                "disabled"
            } else if active.join("down").exists() {
                "down"
            } else {
                "enabled"
            };
            println!("{name}: {state}");
        }
        _ => {
            eprintln!("usage: inizctl <enable|disable|status> <sv> [base_dir]");
            std::process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args[0].ends_with("inizctl") {
        run_ctl(&args);
        return;
    }

    let base = PathBuf::from(args.get(1).map(String::as_str).unwrap_or("/var"));
    let sv_dir = base.join("service");
    let log_dir = base.join("logs");
    boot::early_init("/run/iniz");
    let _ = fs::create_dir_all(&sv_dir);
    let _ = fs::create_dir_all(&log_dir);

    let mut dirs: Vec<PathBuf> = fs::read_dir(&sv_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();

    let mut svs: Vec<Sv> = Vec::new();
    let mut pids: HashMap<c_int, usize> = HashMap::new();
    for dir in dirs {
        register_dir(&dir, &mut svs, &mut pids, &log_dir);
    }

    unsafe {
        let mut mask = SigSet { val: [0; 16] };
        sigemptyset(&mut mask);
        sigaddset(&mut mask, SIGCHLD);
        sigaddset(&mut mask, SIGTERM);
        sigaddset(&mut mask, SIGINT);
        sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut());

        let sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
        let ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if let Ok(c_sv) = CString::new(sv_dir.to_string_lossy().as_bytes()) {
            inotify_add_watch(
                ifd,
                c_sv.as_ptr(),
                IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO,
            );
        }

        let epfd = epoll_create1(EPOLL_CLOEXEC);
        let mut ev_s = EpollEvent { events: EPOLLIN, data: 1 };
        let mut ev_i = EpollEvent { events: EPOLLIN, data: 2 };
        epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &mut ev_s);
        epoll_ctl(epfd, EPOLL_CTL_ADD, ifd, &mut ev_i);

        let mut events = [EpollEvent { events: 0, data: 0 }; 8];
        loop {
            let n = epoll_wait(epfd, events.as_mut_ptr(), 8, next_timeout(&svs));
            for i in 0..n.max(0) as usize {
                if events[i].data == 1 {
                    let mut info: SignalfdSiginfo = mem::zeroed();
                    let sz = mem::size_of::<SignalfdSiginfo>();
                    while read(sfd, (&mut info as *mut SignalfdSiginfo).cast(), sz) == sz as isize {
                        match info.ssi_signo as c_int {
                            SIGCHLD => reap(&mut svs, &mut pids, &log_dir, false),
                            SIGTERM | SIGINT => {
                                stop_all(&mut svs, &mut pids, &log_dir);
                                return;
                            }
                            _ => {}
                        }
                    }
                } else if events[i].data == 2 {
                    handle_inotify(ifd, &sv_dir, &log_dir, &mut svs, &mut pids);
                }
            }
            let now = Instant::now();
            for idx in 0..svs.len() {
                if !svs[idx].removed && svs[idx].restart_at.is_some_and(|at| now >= at) {
                    start_sv(idx, &mut svs, &mut pids, &log_dir);
                }
            }
        }
    }
}
