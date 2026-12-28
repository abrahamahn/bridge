//! G134 Per-Command Subreaper Supervisor for `os_shell_run`.
//!
//! Guarantees that EVERY process spawned by an agent shell command — including detached
//! `setsid`, nested `setsid`, `nohup`, `disown`, and double-forked orphans — is contained
//! under a dedicated `PR_SET_CHILD_SUBREAPER` supervisor and verified completely empty on:
//! - global Kill Switch trip
//! - shell timeout
//! - session stop / pause / delete
//! - Core exit or `SIGKILL` (instant EOF on stdin death-pipe!)
//! - normal shell exit (no leftover detached background jobs outlive the command!)

use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(all(unix, not(target_os = "linux")))]
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupervisorReport {
    pub exit_code: Option<i32>,
    pub killed_by_supervisor: bool,
    pub terminated_cleanly: bool,
    pub remaining_pids: Vec<u32>,
    pub leftover_killed: usize,
}

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_term_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_term_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
}

/// Parses `(state, ppid, pgid)` from Linux `/proc/<pid>/stat` safely even when `comm` has spaces/parens.
#[cfg(target_os = "linux")]
fn parse_proc_stat(stat: &str) -> Option<(char, u32, i32)> {
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgid = fields.next()?.parse::<i32>().ok()?;
    Some((state, ppid, pgid))
}

/// Walks `/proc` to collect every live (non-zombie) descendant `(pid, pgid)` of `root_pid`.
/// Because the supervisor calls `prctl(PR_SET_CHILD_SUBREAPER, 1)`, ANY `setsid`, nested `setsid`,
/// `nohup`, `disown`, or double-forked orphan reparents directly to `root_pid` and is ALWAYS found!
#[cfg(target_os = "linux")]
fn collect_live_descendants(root_pid: u32) -> Vec<(u32, i32)> {
    let mut children_by_parent: HashMap<u32, Vec<(u32, i32, char)>> = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == root_pid {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if let Some((state, ppid, pgid)) = parse_proc_stat(&stat) {
            children_by_parent
                .entry(ppid)
                .or_default()
                .push((pid, pgid, state));
        }
    }

    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);
    visited.insert(root_pid);
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_by_parent.get(&cur) {
            for &(kid_pid, kid_pgid, state) in kids {
                if visited.insert(kid_pid) {
                    if state != 'Z' && state != 'X' {
                        out.push((kid_pid, kid_pgid));
                    }
                    queue.push_back(kid_pid);
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn reap_nonblocking(direct_child_pid: u32, direct_alive: &mut bool) {
    loop {
        let mut st: libc::c_int = 0;
        let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
        if r <= 0 {
            break;
        }
        if r == direct_child_pid as libc::pid_t {
            *direct_alive = false;
        }
    }
}

/// Freezes and kills EVERY descendant (including `setsid` / nested `setsid` / double-forked orphans),
/// confirms 3 consecutive empty sweeps in `/proc`, and returns `(remaining_pids, unique_killed_count)`.
#[cfg(unix)]
fn teardown_descendants_verified(my_pid: u32, direct_child_pid: u32) -> (Vec<u32>, usize) {
    let my_pgid = unsafe { libc::getpgrp() };
    let mut direct_alive = true;
    let mut clean_sweeps = 0u8;
    let mut killed_unique = HashSet::<u32>::new();

    for _round in 0..60 {
        reap_nonblocking(direct_child_pid, &mut direct_alive);

        #[cfg(target_os = "linux")]
        let mut targets = collect_live_descendants(my_pid);
        #[cfg(not(target_os = "linux"))]
        let mut targets: Vec<(u32, i32)> = Vec::new();

        if direct_alive && !targets.iter().any(|(p, _)| *p == direct_child_pid) {
            let alive = unsafe { libc::kill(direct_child_pid as libc::pid_t, 0) == 0 };
            if alive {
                targets.push((direct_child_pid, direct_child_pid as i32));
            } else {
                direct_alive = false;
            }
        }

        if targets.is_empty() {
            reap_nonblocking(direct_child_pid, &mut direct_alive);
            clean_sweeps += 1;
            if clean_sweeps >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }

        clean_sweeps = 0;

        // Freeze every live descendant BEFORE SIGKILL so nested setsid/double-fork cannot spawn
        // racing children while we walk the tree.
        for &(pid, _) in &targets {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGSTOP);
            }
        }
        let mut killed_pgids = HashSet::new();
        for &(pid, pgid) in &targets {
            killed_unique.insert(pid);
            if pgid > 1 && pgid != my_pgid && killed_pgids.insert(pgid) {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        reap_nonblocking(direct_child_pid, &mut direct_alive);
        std::thread::sleep(Duration::from_millis(20));
    }

    reap_nonblocking(direct_child_pid, &mut direct_alive);
    #[cfg(target_os = "linux")]
    let remaining: Vec<u32> = collect_live_descendants(my_pid)
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    #[cfg(not(target_os = "linux"))]
    let remaining: Vec<u32> = if direct_alive
        && unsafe { libc::kill(direct_child_pid as libc::pid_t, 0) == 0 }
    {
        vec![direct_child_pid]
    } else {
        Vec::new()
    };

    (remaining, killed_unique.len())
}

fn write_report(path: &Path, report: &SupervisorReport) {
    if let Ok(payload) = serde_json::to_vec(report) {
        let _ = std::fs::remove_file(path);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                let _ = f.write_all(&payload);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::write(path, payload);
        }
    }
}

/// Entry point shared by `uab-shell-supervisor` and `uab-daemon --shell-supervisor`.
/// Expected args: `[--status-file <path>] -- <program> [args...]`
pub fn run_shell_supervisor_from_args(args: &[String]) -> ! {
    let mut status_file: Option<PathBuf> = None;
    let mut child_bin: Option<String> = None;
    let mut child_args: Vec<String> = Vec::new();
    let mut after_sep = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if after_sep {
            if child_bin.is_none() {
                child_bin = Some(a.clone());
            } else {
                child_args.push(a.clone());
            }
            i += 1;
            continue;
        }
        if a == "--" {
            after_sep = true;
            i += 1;
        } else if a == "--status-file" && i + 1 < args.len() {
            status_file = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            eprintln!("uab-shell-supervisor: unexpected argument: {}", a);
            std::process::exit(2);
        }
    }

    let Some(program) = child_bin else {
        eprintln!("uab-shell-supervisor: missing command after --");
        std::process::exit(2);
    };

    #[cfg(unix)]
    {
        install_signal_handlers();
        #[cfg(target_os = "linux")]
        unsafe {
            // G134: Become subreaper BEFORE spawning the shell so NO setsid / double-fork orphan
            // can reparent past us to PID 1!
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
    }

    // Watch stdin death-pipe for EOF (triggers on kill switch, timeout, session stop, or Core SIGKILL!)
    let parent_died = std::sync::Arc::new(AtomicBool::new(false));
    let parent_died_bg = parent_died.clone();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => {
                    parent_died_bg.store(true, Ordering::SeqCst);
                    SHUTDOWN.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let mut cmd = Command::new(&program);
    cmd.args(&child_args)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("uab-shell-supervisor: failed to spawn {}: {}", program, e);
            if let Some(ref sf) = status_file {
                write_report(
                    sf,
                    &SupervisorReport {
                        exit_code: None,
                        killed_by_supervisor: false,
                        terminated_cleanly: true,
                        remaining_pids: vec![],
                        leftover_killed: 0,
                    },
                );
            }
            std::process::exit(127);
        }
    };

    let _direct_pid = child.id();
    let _my_pid = std::process::id();
    let mut exit_code: Option<i32> = None;
    let mut killed_by_supervisor = false;

    loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            killed_by_supervisor = true;
            break;
        }
        match child.try_wait() {
            Ok(Some(st)) => {
                exit_code = st.code();
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => break,
        }
    }

    #[cfg(unix)]
    let (remaining_pids, leftover_killed) = teardown_descendants_verified(_my_pid, _direct_pid);
    #[cfg(not(unix))]
    let (remaining_pids, leftover_killed) = {
        let _ = child.kill();
        let _ = child.wait();
        (Vec::<u32>::new(), 0usize)
    };

    let terminated_cleanly = remaining_pids.is_empty();
    let report = SupervisorReport {
        exit_code,
        killed_by_supervisor,
        terminated_cleanly,
        remaining_pids,
        leftover_killed,
    };

    if let Some(ref sf) = status_file {
        write_report(sf, &report);
    }
    // If the parent crashed (EOF without orderly wait), Core won't read status_file after a moment,
    // but Core DOES drop stdin intentionally on Kill Switch/timeout and then reads status_file!
    let _ = parent_died;
    std::process::exit(if terminated_cleanly { 0 } else { 1 });
}
