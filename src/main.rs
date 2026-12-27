mod boot;
mod plan;

use std::env;
use std::ffi::{c_int, c_void};
use std::fs::{self, OpenOptions};
use std::mem;
use std::os::unix::fs::symlink;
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
const WNOHANG: c_int = 1;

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

unsafe extern "C" {
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
    fn epoll_create1(flags: c_int) -> c_int;
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    fn epoll_wait(epfd: c_int, events: *mut EpollEvent, maxevents: c_int, timeout: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn killpg(pgrp: c_int, sig: c_int) -> c_int;
}

fn spawn_entry(entry: &plan::PlanEntry, log_dir: &Path, pgids: &mut Vec<c_int>) {
    let Some((prog, args)) = entry.argv.split_first() else {
        return;
    };
    let log_path = log_dir.join(format!("{}.log", entry.name));
    let mut cmd = Command::new(prog);
    cmd.args(args).stdin(Stdio::null()).process_group(0);

    if let Ok(out) = OpenOptions::new().create(true).append(true).open(&log_path) {
        if let Ok(err) = out.try_clone() {
            cmd.stdout(Stdio::from(out)).stderr(Stdio::from(err));
        }
    }

    match entry.kind {
        plan::Kind::Oneshot => {
            let _ = cmd.status();
        }
        plan::Kind::Daemon => {
            if let Ok(child) = cmd.spawn() {
                pgids.push(child.id() as c_int);
            }
        }
    }
}

fn reap_zombies(pgids: &mut Vec<c_int>) {
    let mut st = 0;
    loop {
        let pid = unsafe { waitpid(-1, &mut st, WNOHANG) };
        if pid <= 0 {
            break;
        }
        pgids.retain(|&p| p != pid);
    }
}

fn shutdown_all(pgids: &mut Vec<c_int>) {
    for &pgid in pgids.iter() {
        unsafe {
            killpg(pgid, SIGTERM);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pgids.is_empty() && Instant::now() < deadline {
        reap_zombies(pgids);
        thread::sleep(Duration::from_millis(50));
    }
    for &pgid in pgids.iter() {
        unsafe {
            killpg(pgid, SIGKILL);
        }
    }
    reap_zombies(pgids);
}

fn run_ctl(args: &[String]) {
    let cmd = args.get(1).map(String::as_str).unwrap_or("plan");
    let base = PathBuf::from(args.get(3).map(String::as_str).unwrap_or("/run/iniz"));
    match cmd {
        "enable" | "disable" | "status" => {
            let Some(name) = args.get(2) else {
                eprintln!("usage: inizctl <enable|disable|status> <service> [base_dir]");
                std::process::exit(1);
            };
            let avail = base.join("sv").join(name);
            let active = base.join("service").join(name);
            let _ = fs::create_dir_all(base.join("service"));
            match cmd {
                "enable" => {
                    let _ = fs::remove_file(&active);
                    symlink(&avail, &active).expect("create service symlink");
                    println!("enabled {name}");
                }
                "disable" => {
                    let _ = fs::remove_file(&active);
                    println!("disabled {name}");
                }
                _ => {
                    let state = if active.exists() { "enabled" } else { "disabled" };
                    println!("{name}: {state}");
                }
            }
        }
        _ => {
            let sample = [plan::PlanEntry {
                kind: plan::Kind::Daemon,
                name: "hello".into(),
                argv: vec!["/bin/sleep".into(), "60".into()],
            }];
            plan::write_plan(&base.join("plan.bin"), &sample).expect("write plan.bin");
            println!("wrote {}", base.join("plan.bin").display());
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args[0].ends_with("inizctl") {
        run_ctl(&args);
        return;
    }

    let run_dir = args.get(1).map(String::as_str).unwrap_or("/run/iniz");
    let run_path = Path::new(run_dir);
    let log_dir = run_path.join("logs");
    boot::early_init(run_dir);
    let _ = fs::create_dir_all(&log_dir);

    let mut pgids = Vec::new();
    if let Ok(raw) = fs::read(run_path.join("plan.bin")) {
        if let Ok(entries) = plan::read_plan(&raw) {
            for entry in &entries {
                spawn_entry(entry, &log_dir, &mut pgids);
            }
        }
    }

    unsafe {
        let mut mask = SigSet { val: [0; 16] };
        sigemptyset(&mut mask);
        sigaddset(&mut mask, SIGCHLD);
        sigaddset(&mut mask, SIGTERM);
        sigaddset(&mut mask, SIGINT);
        sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut());

        let sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
        let epfd = epoll_create1(EPOLL_CLOEXEC);
        let mut ev = EpollEvent { events: EPOLLIN, data: sfd as u64 };
        epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &mut ev);

        let mut events = [EpollEvent { events: 0, data: 0 }; 8];
        loop {
            let n = epoll_wait(epfd, events.as_mut_ptr(), 8, -1);
            for _ in 0..n.max(0) {
                let mut info: SignalfdSiginfo = mem::zeroed();
                let sz = mem::size_of::<SignalfdSiginfo>();
                while read(sfd, (&mut info as *mut SignalfdSiginfo).cast(), sz) == sz as isize {
                    match info.ssi_signo as c_int {
                        SIGCHLD => reap_zombies(&mut pgids),
                        SIGTERM | SIGINT => {
                            shutdown_all(&mut pgids);
                            return;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}
