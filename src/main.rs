mod boot;

use std::collections::HashMap;
use std::env;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::io::FromRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGKILL: c_int = 9;
const SIGUSR2: c_int = 12;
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
const O_RDWR: c_int = 2;
const O_NONBLOCK: c_int = 0o0004000;
const O_CLOEXEC: c_int = 0o2000000;
const WNOHANG: c_int = 1;
const MAX_BACKOFF_MS: u64 = 10_000;
const CTRL_BASE: u64 = 100;
const RB_AUTOBOOT: c_int = 0x0123_4567u32 as c_int;
const RB_POWER_OFF: c_int = 0x4321_fedcu32 as c_int;

#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    val: [u64; 16],
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[cfg(not(target_arch = "x86_64"))]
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

const _: [(); 128] = [(); mem::size_of::<SignalfdSiginfo>()];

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
    fn mkfifo(pathname: *const c_char, mode: u32) -> c_int;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn epoll_create1(flags: c_int) -> c_int;
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    fn epoll_wait(epfd: c_int, events: *mut EpollEvent, maxevents: c_int, timeout: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn pipe(fds: *mut c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn dup(fd: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn killpg(pgrp: c_int, sig: c_int) -> c_int;
    fn sync();
    fn reboot(cmd: c_int) -> c_int;
}

struct Sv {
    name: String,
    dir: PathBuf,
    pgid: Option<c_int>,
    finish_pgid: Option<c_int>,
    log_pgid: Option<c_int>,
    log_write_fd: c_int,
    ctrl_id: u64,
    ctrl_fd: c_int,
    want_up: bool,
    run_once: bool,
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

fn write_stat(dir: &Path, state: &str, pid: Option<c_int>) {
    let sup = dir.join("supervise");
    let _ = fs::create_dir_all(&sup);
    let _ = fs::write(sup.join("stat"), format!("{state}\n"));
    let pid_path = sup.join("pid");
    match pid {
        Some(p) => {
            let _ = fs::write(pid_path, format!("{p}\n"));
        }
        None => {
            let _ = fs::remove_file(pid_path);
        }
    }
}

fn open_control_fifo(dir: &Path, epfd: c_int, ctrl_id: u64) -> c_int {
    let sup = dir.join("supervise");
    let _ = fs::create_dir_all(&sup);
    let fifo = sup.join("control");
    let Ok(c_fifo) = CString::new(fifo.to_string_lossy().as_bytes()) else {
        return -1;
    };
    unsafe {
        mkfifo(c_fifo.as_ptr(), 0o600);
        let fd = open(c_fifo.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if fd >= 0 {
            let mut ev = EpollEvent {
                events: EPOLLIN,
                data: CTRL_BASE + ctrl_id,
            };
            epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev);
        }
        fd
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

fn run_stage_bounded(bin: &Path, log_file: &Path, limit: Duration) {
    if !is_exec(bin) {
        return;
    }
    let Ok(mut child) = build_cmd(bin, log_file).spawn() else {
        return;
    };
    let pgid = child.id() as c_int;
    let deadline = Instant::now() + limit;
    let mut escalated = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    unsafe {
                        killpg(pgid, if escalated { SIGKILL } else { SIGTERM });
                    }
                    if escalated {
                        let _ = child.wait();
                        break;
                    }
                    escalated = true;
                    thread::sleep(Duration::from_millis(200));
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

fn dup_stdio(fd: c_int) -> Option<Stdio> {
    if fd < 0 {
        return None;
    }
    let d = unsafe { dup(fd) };
    if d < 0 {
        None
    } else {
        Some(unsafe { Stdio::from_raw_fd(d) })
    }
}

fn start_sv(idx: usize, svs: &mut [Sv], pids: &mut HashMap<c_int, usize>, log_dir: &Path) {
    let run_file = svs[idx].dir.join("run");
    if !is_exec(&run_file) || svs[idx].finish_pgid.is_some() {
        return;
    }
    let log_run = svs[idx].dir.join("log").join("run");
    let child_res = if is_exec(&log_run) {
        if svs[idx].log_pgid.is_none() {
            let mut fds = [0 as c_int; 2];
            if unsafe { pipe(fds.as_mut_ptr()) } == 0 {
                let log_in = unsafe { Stdio::from_raw_fd(fds[0]) };
                if let Ok(logger) = Command::new(&log_run)
                    .current_dir(svs[idx].dir.join("log"))
                    .stdin(log_in)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .process_group(0)
                    .spawn()
                {
                    svs[idx].log_pgid = Some(logger.id() as c_int);
                    svs[idx].log_write_fd = fds[1];
                } else {
                    unsafe {
                        close(fds[1]);
                    }
                }
            }
        }
        if let (Some(sv_out), Some(sv_err)) = (
            dup_stdio(svs[idx].log_write_fd),
            dup_stdio(svs[idx].log_write_fd),
        ) {
            Command::new(&run_file)
                .stdin(Stdio::null())
                .stdout(sv_out)
                .stderr(sv_err)
                .process_group(0)
                .spawn()
        } else {
            let log_file = log_dir.join(format!("{}.log", svs[idx].name));
            build_cmd(&run_file, &log_file).spawn()
        }
    } else {
        let log_file = log_dir.join(format!("{}.log", svs[idx].name));
        build_cmd(&run_file, &log_file).spawn()
    };
    if let Ok(child) = child_res {
        let pid = child.id();
        boot::cgroup_attach(&svs[idx].name, pid);
        svs[idx].pgid = Some(pid as c_int);
        svs[idx].restart_at = None;
        pids.insert(pid as c_int, idx);
        write_stat(&svs[idx].dir, "run", Some(pid as c_int));
    }
}

fn schedule_restart(sv: &mut Sv, stopping: bool) {
    if !stopping && !sv.removed && sv.want_up {
        let shift = sv.failures.min(6);
        let delay = (250u64 << shift).min(MAX_BACKOFF_MS);
        sv.failures = sv.failures.saturating_add(1);
        sv.restart_at = Some(Instant::now() + Duration::from_millis(delay));
    }
}

fn terminate_sv(sv: &Sv, sig: c_int) {
    if sig == SIGKILL && boot::cgroup_kill(&sv.name) {
        return;
    }
    if let Some(pgid) = sv.pgid {
        unsafe {
            killpg(pgid, sig);
        }
    }
    if let Some(fpgid) = sv.finish_pgid {
        unsafe {
            killpg(fpgid, sig);
        }
    }
}

fn register_dir(
    dir: &Path,
    epfd: c_int,
    next_ctrl_id: &mut u64,
    svs: &mut Vec<Sv>,
    pids: &mut HashMap<c_int, usize>,
    log_dir: &Path,
) {
    let Some(name) = dir.file_name().map(|s| s.to_string_lossy().into_owned()) else {
        return;
    };
    let run_file = dir.join("run");
    if !is_exec(&run_file) {
        return;
    }
    let is_down = dir.join("down").exists();
    let is_once = dir.join("once").exists();

    if let Some(pos) = svs.iter().position(|s| s.name == name) {
        svs[pos].removed = false;
        svs[pos].dir = dir.to_path_buf();
        svs[pos].want_up = !is_down && !is_once;
        svs[pos].run_once = is_once && !is_down;
        if !is_down && svs[pos].pgid.is_none() && svs[pos].restart_at.is_none() {
            start_sv(pos, svs, pids, log_dir);
        }
        return;
    }

    let ctrl_id = *next_ctrl_id;
    *next_ctrl_id += 1;
    let ctrl_fd = open_control_fifo(dir, epfd, ctrl_id);
    let idx = svs.len();
    svs.push(Sv {
        name,
        dir: dir.to_path_buf(),
        pgid: None,
        finish_pgid: None,
        log_pgid: None,
        log_write_fd: -1,
        ctrl_id,
        ctrl_fd,
        want_up: !is_down && !is_once,
        run_once: is_once && !is_down,
        removed: false,
        failures: 0,
        restart_at: None,
    });
    if is_down {
        write_stat(&svs[idx].dir, "down", None);
    } else {
        start_sv(idx, svs, pids, log_dir);
    }
}

fn handle_control(
    idx: usize,
    svs: &mut [Sv],
    pids: &mut HashMap<c_int, usize>,
    log_dir: &Path,
) {
    let fd = svs[idx].ctrl_fd;
    if fd < 0 {
        return;
    }
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        for &b in &buf[..n as usize] {
            match b {
                b'u' => {
                    svs[idx].want_up = true;
                    svs[idx].run_once = false;
                    svs[idx].failures = 0;
                    if svs[idx].pgid.is_none() {
                        start_sv(idx, svs, pids, log_dir);
                    }
                }
                b'd' => {
                    svs[idx].want_up = false;
                    svs[idx].run_once = false;
                    svs[idx].restart_at = None;
                    if let Some(pgid) = svs[idx].pgid {
                        write_stat(&svs[idx].dir, "stopping", Some(pgid));
                        terminate_sv(&svs[idx], SIGTERM);
                    } else {
                        write_stat(&svs[idx].dir, "down", None);
                    }
                }
                b'o' => {
                    svs[idx].want_up = false;
                    svs[idx].run_once = true;
                    if svs[idx].pgid.is_none() {
                        start_sv(idx, svs, pids, log_dir);
                    }
                }
                b't' => terminate_sv(&svs[idx], SIGTERM),
                b'h' => terminate_sv(&svs[idx], SIGHUP),
                _ => {}
            }
        }
    }
}

fn reap(svs: &mut [Sv], pids: &mut HashMap<c_int, usize>, log_dir: &Path, stopping: bool) {
    let mut st = 0;
    loop {
        let pid = unsafe { waitpid(-1, &mut st, WNOHANG) };
        if pid <= 0 {
            break;
        }
        if let Some(pos) = svs.iter().position(|s| s.log_pgid == Some(pid)) {
            svs[pos].log_pgid = None;
            continue;
        }
        if let Some(pos) = svs.iter().position(|s| s.finish_pgid == Some(pid)) {
            svs[pos].finish_pgid = None;
            write_stat(&svs[pos].dir, "down", None);
            schedule_restart(&mut svs[pos], stopping);
            continue;
        }
        if let Some(idx) = pids.remove(&pid) {
            svs[idx].pgid = None;
            svs[idx].run_once = false;
            let finish = svs[idx].dir.join("finish");
            if !stopping && is_exec(&finish) {
                let log_file = log_dir.join(format!("{}.log", svs[idx].name));
                if let Ok(child) = build_cmd(&finish, &log_file)
                    .arg(exit_code(st).to_string())
                    .spawn()
                {
                    let fpid = child.id() as c_int;
                    svs[idx].finish_pgid = Some(fpid);
                    write_stat(&svs[idx].dir, "finish", Some(fpid));
                    continue;
                }
            }
            write_stat(&svs[idx].dir, "down", None);
            schedule_restart(&mut svs[idx], stopping);
        }
    }
}

fn handle_inotify(
    ifd: c_int,
    epfd: c_int,
    next_ctrl_id: &mut u64,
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
                        register_dir(
                            &sv_dir.join(name.as_ref()),
                            epfd,
                            next_ctrl_id,
                            svs,
                            pids,
                            log_dir,
                        );
                    } else if (ev.mask & (IN_DELETE | IN_MOVED_FROM)) != 0 {
                        if let Some(s) = svs.iter_mut().find(|s| s.name == name.as_ref()) {
                            s.removed = true;
                            s.want_up = false;
                            s.restart_at = None;
                            terminate_sv(s, SIGTERM);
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

fn any_active(svs: &[Sv], pids: &HashMap<c_int, usize>) -> bool {
    !pids.is_empty() || svs.iter().any(|s| s.finish_pgid.is_some())
}

fn stop_all(svs: &mut [Sv], pids: &mut HashMap<c_int, usize>, log_dir: &Path) {
    for s in svs.iter() {
        terminate_sv(s, SIGHUP);
        terminate_sv(s, SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(50);
    while any_active(svs, pids) && Instant::now() < deadline {
        reap(svs, pids, log_dir, true);
        thread::sleep(Duration::from_millis(5));
    }
    for s in svs.iter() {
        terminate_sv(s, SIGKILL);
    }
    reap(svs, pids, log_dir, true);
    for s in svs.iter_mut() {
        if s.log_write_fd >= 0 {
            unsafe {
                close(s.log_write_fd);
            }
            s.log_write_fd = -1;
        }
        if let Some(lpgid) = s.log_pgid {
            unsafe {
                killpg(lpgid, SIGTERM);
            }
        }
    }
    let log_deadline = Instant::now() + Duration::from_millis(50);
    while svs.iter().any(|s| s.log_pgid.is_some()) && Instant::now() < log_deadline {
        reap(svs, pids, log_dir, true);
        thread::sleep(Duration::from_millis(5));
    }
}

fn send_fifo(active: &Path, byte: u8) {
    let fifo = active.join("supervise").join("control");
    let Ok(mut f) = OpenOptions::new().write(true).open(&fifo) else {
        eprintln!("cannot open {}", fifo.display());
        std::process::exit(1);
    };
    if let Err(e) = f.write_all(&[byte]) {
        eprintln!("write {}: {e}", fifo.display());
        std::process::exit(1);
    }
}

fn run_ctl(args: &[String]) {
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    if cmd == "poweroff" || cmd == "reboot" {
        let sig = if cmd == "reboot" { SIGINT } else { SIGUSR2 };
        if unsafe { kill(1, sig) } != 0 {
            eprintln!(
                "inizctl {cmd}: failed to signal PID 1: {}",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
        return;
    }
    if args.len() < 3 {
        eprintln!(
            "usage: inizctl <enable|disable|status|up|down|once|term|hup> <sv> [base_dir] | <poweroff|reboot>"
        );
        std::process::exit(1);
    }
    let name = args[2].as_str();
    let base = PathBuf::from(args.get(3).map(String::as_str).unwrap_or("/etc/iniz"));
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
            if let Err(e) = symlink(&avail, &active) {
                eprintln!("symlink {}: {e}", active.display());
                std::process::exit(1);
            }
            println!("enabled {name}");
        }
        "disable" => {
            let _ = fs::remove_file(&active);
            println!("disabled {name}");
        }
        "status" => {
            if !active.exists() {
                println!("{name}: disabled");
            } else {
                let sup = active.join("supervise");
                let st = fs::read_to_string(sup.join("stat"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| {
                        if active.join("down").exists() {
                            "down".into()
                        } else {
                            "enabled".into()
                        }
                    });
                let pid = fs::read_to_string(sup.join("pid"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                match pid {
                    Some(p) => println!("{name}: {st} (pid {p})"),
                    None => println!("{name}: {st}"),
                }
            }
        }
        "up" => send_fifo(&active, b'u'),
        "down" => send_fifo(&active, b'd'),
        "once" => send_fifo(&active, b'o'),
        "term" => send_fifo(&active, b't'),
        "hup" => send_fifo(&active, b'h'),
        _ => {
            eprintln!(
                "usage: inizctl <enable|disable|status|up|down|once|term|hup> <sv> [base_dir] | <poweroff|reboot>"
            );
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

    let base = PathBuf::from(
        args.get(1)
            .map(String::as_str)
            .filter(|a| a.starts_with('/'))
            .unwrap_or("/etc/iniz"),
    );
    let sv_dir = base.join("service");
    let log_dir = base.join("logs");
    let etc_base = if std::process::id() == 1 {
        Path::new("/")
    } else {
        base.as_path()
    };
    let stage1 = etc_base.join("etc/iniz/1");
    let stage3 = etc_base.join("etc/iniz/3");
    let pid1_enter_ms = boot::mono_ms();
    if std::process::id() == 1 {
        println!("INIZ_ENTER_MS={pid1_enter_ms}");
    }
    boot::early_init("/run/iniz");
    let _ = fs::create_dir_all(&sv_dir);
    let _ = fs::create_dir_all(&log_dir);
    run_stage_bounded(&stage1, &log_dir.join("stage1.log"), Duration::from_secs(10));

    unsafe {
        let mut mask = SigSet { val: [0; 16] };
        sigemptyset(&mut mask);
        sigaddset(&mut mask, SIGCHLD);
        sigaddset(&mut mask, SIGUSR2);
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

        let mut dirs: Vec<PathBuf> = fs::read_dir(&sv_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        dirs.sort();

        let mut next_ctrl_id = 0u64;
        let mut svs: Vec<Sv> = Vec::new();
        let mut pids: HashMap<c_int, usize> = HashMap::new();
        for dir in dirs {
            register_dir(&dir, epfd, &mut next_ctrl_id, &mut svs, &mut pids, &log_dir);
        }

        if std::process::id() == 1 {
            let ready_ms = boot::mono_ms();
            println!(
                "INIZ_READY_MS={ready_ms} (userspace={}ms)",
                ready_ms.saturating_sub(pid1_enter_ms)
            );
        }
        let mut events = [EpollEvent { events: 0, data: 0 }; 8];
        loop {
            let n = epoll_wait(epfd, events.as_mut_ptr(), 8, next_timeout(&svs));
            for i in 0..n.max(0) as usize {
                let tag = events[i].data;
                if tag == 1 {
                    let mut info: SignalfdSiginfo = mem::zeroed();
                    let sz = mem::size_of::<SignalfdSiginfo>();
                    while read(sfd, (&mut info as *mut SignalfdSiginfo).cast(), sz) == sz as isize {
                        match info.ssi_signo as c_int {
                            SIGCHLD => reap(&mut svs, &mut pids, &log_dir, false),
                            SIGTERM | SIGINT | SIGUSR2 => {
                                stop_all(&mut svs, &mut pids, &log_dir);
                                run_stage_bounded(
                                    &stage3,
                                    &log_dir.join("stage3.log"),
                                    Duration::from_millis(250),
                                );
                                if std::process::id() == 1 {
                                    sync();
                                    let cmd = if info.ssi_signo as c_int == SIGINT {
                                        RB_AUTOBOOT
                                    } else {
                                        RB_POWER_OFF
                                    };
                                    reboot(cmd);
                                }
                                return;
                            }
                            _ => {}
                        }
                    }
                } else if tag == 2 {
                    handle_inotify(
                        ifd,
                        epfd,
                        &mut next_ctrl_id,
                        &sv_dir,
                        &log_dir,
                        &mut svs,
                        &mut pids,
                    );
                } else if tag >= CTRL_BASE {
                    let cid = tag - CTRL_BASE;
                    if let Some(idx) = svs.iter().position(|s| s.ctrl_id == cid) {
                        handle_control(idx, &mut svs, &mut pids, &log_dir);
                    }
                }
            }
            let now = Instant::now();
            for idx in 0..svs.len() {
                if !svs[idx].removed
                    && svs[idx].want_up
                    && svs[idx].finish_pgid.is_none()
                    && svs[idx].restart_at.is_some_and(|at| now >= at)
                {
                    start_sv(idx, &mut svs, &mut pids, &log_dir);
                }
            }
        }
    }
}
