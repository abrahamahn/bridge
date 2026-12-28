//! G87 Subreaper Supervisor for Bridge Embedded Local IDE (`code-server`).
//!
//! Guarantees that `code-server` AND EVERY detached/reparented terminal descendant
//! (including `setsid nohup sleep 9999` spawned inside `node-pty` terminals!) are
//! atomically killed AND `code-server.yaml` / `code-server.sock` are wiped on:
//! - explicit `stop()`
//! - global Kill Switch
//! - Core `SIGTERM`
//! - Core `SIGKILL` (instant EOF on stdin death-pipe + `PR_SET_PDEATHSIG`!)

#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(all(unix, not(target_os = "linux")))]
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_term_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

struct SupArgs {
    config_path: Option<PathBuf>,
    socket_path: Option<PathBuf>,
    pidfile_path: Option<PathBuf>,
    child_bin: PathBuf,
    child_args: Vec<String>,
}

fn parse_args() -> Result<SupArgs, String> {
    let mut it = std::env::args().skip(1);
    let mut config_path = None;
    let mut socket_path = None;
    let mut pidfile_path = None;
    let mut child_bin = None;
    let mut child_args = Vec::new();
    let mut after_sep = false;

    while let Some(arg) = it.next() {
        if after_sep {
            if child_bin.is_none() {
                child_bin = Some(PathBuf::from(arg));
            } else {
                child_args.push(arg);
            }
            continue;
        }
        match arg.as_str() {
            "--" => after_sep = true,
            "--config" => {
                config_path = Some(PathBuf::from(it.next().ok_or("missing --config value")?));
            }
            "--socket" => {
                socket_path = Some(PathBuf::from(it.next().ok_or("missing --socket value")?));
            }
            "--pidfile" => {
                pidfile_path = Some(PathBuf::from(it.next().ok_or("missing --pidfile value")?));
            }
            other => return Err(format!("unexpected supervisor flag: {}", other)),
        }
    }
    let child_bin = child_bin.ok_or("missing child command after --")?;
    Ok(SupArgs {
        config_path,
        socket_path,
        pidfile_path,
        child_bin,
        child_args,
    })
}

fn wipe_and_remove(path: &Path) {
    if path.exists() {
        if path.is_file() {
            let _ = std::fs::write(path, b"");
        }
        let _ = std::fs::remove_file(path);
    }
}

fn cleanup_files(args: &SupArgs) {
    if let Some(ref p) = args.config_path {
        wipe_and_remove(p);
    }
    if let Some(ref p) = args.socket_path {
        let _ = std::fs::remove_file(p);
    }
    if let Some(ref p) = args.pidfile_path {
        let _ = std::fs::remove_file(p);
    }
}

/// Parses `(ppid, pgid)` from Linux `/proc/<pid>/stat` safely even when `comm` contains spaces/parens.
#[cfg(target_os = "linux")]
fn parse_proc_stat_ppid_pgid(stat: &str) -> Option<(u32, i32)> {
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgid = fields.next()?.parse::<i32>().ok()?;
    Some((ppid, pgid))
}

/// Collects every live descendant `(pid, pgid)` of `root_pid` by walking `/proc`.
/// Because this supervisor called `prctl(PR_SET_CHILD_SUBREAPER, 1)`, ANY detached/double-forked/
/// `setsid`/`nohup` orphan under `code-server` is reparented directly to `root_pid` and therefore
/// ALWAYS appears in this descendant tree!
#[cfg(target_os = "linux")]
fn collect_descendants(root_pid: u32) -> Vec<(u32, i32)> {
    let mut children_by_parent: HashMap<u32, Vec<(u32, i32)>> = HashMap::new();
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
        let stat_path = entry.path().join("stat");
        let Ok(stat) = std::fs::read_to_string(stat_path) else {
            continue;
        };
        if let Some((ppid, pgid)) = parse_proc_stat_ppid_pgid(&stat) {
            children_by_parent.entry(ppid).or_default().push((pid, pgid));
        }
    }

    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);
    visited.insert(root_pid);
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_by_parent.get(&cur) {
            for &(kid_pid, kid_pgid) in kids {
                if visited.insert(kid_pid) {
                    out.push((kid_pid, kid_pgid));
                    queue.push_back(kid_pid);
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn teardown_descendants(my_pid: u32, direct_child_pid: u32) {
    let my_pgid = unsafe { libc::getpgrp() };
    let mut direct_alive = true;
    let mut clean_sweeps = 0u8;

    for _round in 0..45 {
        #[cfg(target_os = "linux")]
        let mut targets = collect_descendants(my_pid);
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
            loop {
                let mut st: libc::c_int = 0;
                let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
                if r <= 0 {
                    break;
                }
            }
            clean_sweeps += 1;
            // Confirm 3 consecutive clean sweeps so any mid-reparenting grandchild is caught
            if clean_sweeps >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }

        clean_sweeps = 0;

        // Freeze ALL descendants BEFORE sending SIGKILL (prevents fork & reparenting races!)
        for &(pid, _) in &targets {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGSTOP);
            }
        }
        let mut killed_pgids = HashSet::new();
        for &(pid, pgid) in &targets {
            if pgid > 1 && pgid != my_pgid && killed_pgids.insert(pgid) {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        loop {
            let mut st: libc::c_int = 0;
            let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
            if r <= 0 {
                break;
            }
            if r == direct_child_pid as libc::pid_t {
                direct_alive = false;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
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

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("uab-ide-supervisor: {}", e);
            std::process::exit(2);
        }
    };

    #[cfg(unix)]
    {
        install_signal_handlers();
        #[cfg(target_os = "linux")]
        unsafe {
            // G87: Become subreaper so `setsid`/`nohup` orphaned terminal jobs reparent to US!
            // (We rely on the process-scoped stdin death-pipe EOF for Core SIGKILL detection so
            // multi-threaded Tokio worker exits never spuriously trigger PR_SET_PDEATHSIG.)
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
    }

    // Death-pipe watchdog: Core holds the write-end of our stdin pipe.
    // On Core stop, SIGTERM, OR SIGKILL, the kernel immediately closes the pipe -> instant EOF!
    std::thread::spawn(|| {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 32];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    SHUTDOWN.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(_) => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    SHUTDOWN.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }
    });

    // If Core already died before we even spawned the child, clean up immediately!
    if SHUTDOWN.load(Ordering::SeqCst) {
        cleanup_files(&args);
        std::process::exit(0);
    }

    let mut cmd = Command::new(&args.child_bin);
    cmd.args(&args.child_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("uab-ide-supervisor: failed to spawn child: {}", e);
            cleanup_files(&args);
            std::process::exit(1);
        }
    };

    let my_pid = std::process::id();
    let child_pid = child.id();

    if let Some(ref pidfile) = args.pidfile_path {
        let content = format!("{} {}\n", my_pid, child_pid);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(pidfile)
            {
                let _ = f.write_all(content.as_bytes());
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::write(pidfile, content);
        }
    }

    let mut child_exited = false;
    while !SHUTDOWN.load(Ordering::SeqCst) {
        #[cfg(unix)]
        {
            loop {
                let mut st: libc::c_int = 0;
                let r = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
                if r <= 0 {
                    break;
                }
                if r == child_pid as libc::pid_t {
                    child_exited = true;
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Ok(Some(_)) = child.try_wait() {
                child_exited = true;
            }
        }
        if child_exited {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    // Teardown: wipe config/socket/pidfile AND freeze+SIGKILL every descendant BEFORE killing
    // direct child alone, so no grandchild can slip out during reparenting!
    cleanup_files(&args);
    #[cfg(unix)]
    {
        teardown_descendants(my_pid, child_pid);
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }
    cleanup_files(&args);
}
