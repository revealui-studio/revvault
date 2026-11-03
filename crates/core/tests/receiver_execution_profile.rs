//! A real single-task executable: libtest's worker thread cannot model admission.
//! Only synthetic local files are used; no custody paths or privileges are needed.
#[cfg(target_os = "linux")]
#[path = "../src/service/receiver/linux/execution_profile.rs"]
mod execution_profile;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--synthetic-child") {
        child(&args[2], std::path::Path::new(&args[3]));
        return;
    }
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0
    );
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
    let fixture_started = std::time::Instant::now();
    let modes = [
        "valid",
        "thread",
        "child",
        "shared-map",
        "shared-write-map",
        "anonymous-fd",
        "async-fd",
        "inherited-filter",
        "inherited-false-success",
        "fork",
        "vfork",
        "clone",
        "clone3",
        "execve",
        "execveat",
        "io-setup",
        "io-submit",
        "uring-setup",
        "uring-enter",
        "uring-register",
        "shared-after",
        "ptrace",
        "process-vm",
        "pidfd-getfd",
        "socket",
        "socketpair",
        "recvmsg",
        "sendmsg",
        "shmat",
        "mount",
        "unshare",
        "bpf",
        "userfaultfd",
        "unknown",
        "x32",
        "compat",
        "seccomp-listener",
        "seccomp-unsynced",
        "fcntl-async",
        "ioctl-write",
    ];
    for mode in modes {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("synthetic-custody");
        fs::write(&data, b"unchanged synthetic custody").unwrap();
        let output = run_owned_case(
            Command::new(&args[0])
                .args(["--synthetic-child", mode])
                .arg(root.path())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        if matches!(mode, "x32" | "compat") {
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGSYS),
                "{mode}: {:?}",
                output
            );
        } else {
            assert!(output.status.success(), "{mode}: {:?}", output);
        }
        assert_eq!(
            fs::read(&data).unwrap(),
            b"unchanged synthetic custody",
            "{mode}"
        );
        assert!(
            !root.path().join("journal").exists(),
            "{mode} unexpectedly reached mutation"
        );
        println!("test receiver_execution_profile::{mode} ... ok");
    }
    println!(
        "test result: ok. {} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in {:.2}s",
        modes.len(), fixture_started.elapsed().as_secs_f64()
    );
}

// Source-owned synthetic fixture lifetime: retain the original child PID until
// its entire process group is killed, then reap the original and adopted children.
// WNOWAIT keeps the group identity from being reused before group cancellation.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_owned_case(command: &mut std::process::Command) -> std::process::Output {
    use std::{
        io::Read,
        os::{fd::AsRawFd, unix::process::CommandExt},
        time::{Duration, Instant},
    };
    command.process_group(0);
    let mut child = command.spawn().unwrap();
    let pid = child.id() as libc::pid_t;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let limit = Instant::now() + Duration::from_secs(10);
    let mut timed_out = false;
    loop {
        for (reader, buffer) in [
            (&mut stdout as &mut dyn Read, &mut out),
            (&mut stderr as &mut dyn Read, &mut err),
        ] {
            let mut block = [0_u8; 4096];
            loop {
                match reader.read(&mut block) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buffer.len() + n <= 65_536 {
                            buffer.extend_from_slice(&block[..n]);
                        } else {
                            timed_out = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        timed_out = true;
                        break;
                    }
                }
            }
        }
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let wait = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if wait != 0 || unsafe { info.si_pid() } == pid || timed_out {
            break;
        }
        if Instant::now() >= limit {
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let killed = unsafe { libc::kill(-pid, libc::SIGKILL) };
    assert!(killed == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH));
    let reap_limit = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < reap_limit,
            "original fixture child {pid} did not retire after group kill"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    loop {
        let reaped =
            unsafe { libc::waitpid(-pid, std::ptr::null_mut(), libc::WNOHANG | libc::__WALL) };
        if reaped < 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
            break;
        }
        assert!(
            Instant::now() < reap_limit,
            "fixture group {pid} retained an unreaped descendant"
        );
        if reaped == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // No owned process remains to keep these capture pipes open.
    stdout
        .read_to_end(&mut out)
        .expect("owned stdout did not reach EOF after reaping");
    stderr
        .read_to_end(&mut err)
        .expect("owned stderr did not reach EOF after reaping");
    assert!(
        !timed_out,
        "fixture {pid} exceeded its owned time/output bound: {:?}",
        String::from_utf8_lossy(&err)
    );
    std::process::Output {
        status,
        stdout: out,
        stderr: err,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn raw_creation_probe(number: libc::c_long) -> libc::c_long {
    let result;
    // An unexpectedly admitted vfork child must not touch Rust stack state or
    // unwind. The child branch exits inside this single raw assembly operation.
    unsafe {
        core::arch::asm!(
            "syscall", "test rax, rax", "jnz 2f", "xor edi, edi", "mov eax, 60", "syscall", "ud2", "2:",
            inlateout("rax") number => result, in("rdi") 0_usize, in("rsi") 0_usize,
            in("rdx") 0_usize, in("r10") 0_usize, in("r8") 0_usize, in("r9") 0_usize,
            lateout("rcx") _, lateout("r11") _, options(nostack),
        );
    }
    result
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn child(mode: &str, root: &std::path::Path) {
    use std::{fs, os::fd::AsRawFd, sync::mpsc};
    let denied_before_write = |result: std::io::Result<execution_profile::ExecutionProfile>| {
        if result.is_ok() {
            fs::write(root.join("journal"), b"unexpected admission").unwrap();
            panic!("forbidden inherited state admitted");
        }
    };
    match mode {
        "thread" => {
            let (tx, rx) = mpsc::channel();
            let worker = std::thread::spawn(move || rx.recv().unwrap());
            denied_before_write(execution_profile::ExecutionProfile::enter());
            tx.send(()).unwrap();
            worker.join().unwrap();
            return;
        }
        "child" => {
            let mut worker = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let result = execution_profile::ExecutionProfile::enter();
            worker.kill().unwrap();
            worker.wait().unwrap();
            denied_before_write(result);
            return;
        }
        "shared-map" | "shared-write-map" => {
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join("synthetic-custody"))
                .unwrap();
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    if mode == "shared-write-map" {
                        libc::PROT_READ | libc::PROT_WRITE
                    } else {
                        libc::PROT_READ
                    },
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(p, libc::MAP_FAILED);
            denied_before_write(execution_profile::ExecutionProfile::enter());
            assert_eq!(unsafe { libc::munmap(p, 4096) }, 0);
            return;
        }
        "anonymous-fd" => {
            let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
            assert!(fd >= 0);
            denied_before_write(execution_profile::ExecutionProfile::enter());
            unsafe {
                libc::close(fd);
            }
            return;
        }
        "async-fd" => {
            let mut fds = [0; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            assert_eq!(
                unsafe { libc::fcntl(fds[0], libc::F_SETFL, libc::O_ASYNC) },
                0
            );
            denied_before_write(execution_profile::ExecutionProfile::enter());
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return;
        }
        "inherited-filter" | "inherited-false-success" => {
            let mut instructions = [
                libc::sock_filter {
                    code: 0x20,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: 0x15,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_seccomp as u32,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ERRNO
                        | if mode == "inherited-false-success" {
                            0
                        } else {
                            libc::EPERM as u32
                        },
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ALLOW,
                },
            ];
            let program = libc::sock_fprog {
                len: instructions.len() as u16,
                filter: instructions.as_mut_ptr(),
            };
            assert_eq!(
                unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
                0
            );
            assert_eq!(
                unsafe {
                    libc::syscall(
                        libc::SYS_seccomp,
                        libc::SECCOMP_SET_MODE_FILTER,
                        libc::SECCOMP_FILTER_FLAG_TSYNC,
                        &program,
                    )
                },
                0
            );
            denied_before_write(execution_profile::ExecutionProfile::enter());
            return;
        }
        _ => {}
    }
    let _profile = execution_profile::ExecutionProfile::enter().unwrap();
    if mode == "valid" {
        // Normal private allocation, permission changes, entropy and durable
        // synchronous file I/O work under the exact installed production filter.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        unsafe {
            p.cast::<u8>().write(7);
        }
        assert_eq!(unsafe { libc::mprotect(p, 4096, libc::PROT_READ) }, 0);
        assert_eq!(unsafe { libc::munmap(p, 4096) }, 0);
        let temp = root.join("normal-operation");
        fs::write(&temp, b"synthetic").unwrap();
        fs::File::open(&temp).unwrap().sync_all().unwrap();
        fs::remove_file(temp).unwrap();
        return;
    }
    if mode == "compat" {
        unsafe {
            core::arch::asm!("int 0x80",inout("eax") 20_u32=>_,options(nostack));
        }
        panic!("compat syscall escaped");
    }
    if mode == "x32" {
        unsafe {
            libc::syscall(0x40000000 | libc::SYS_getpid);
        }
        panic!("x32 syscall escaped");
    }
    let nr = match mode {
        "fork" => libc::SYS_fork,
        "vfork" => libc::SYS_vfork,
        "clone" => libc::SYS_clone,
        "clone3" => libc::SYS_clone3,
        "execve" => libc::SYS_execve,
        "execveat" => libc::SYS_execveat,
        "io-setup" => libc::SYS_io_setup,
        "io-submit" => libc::SYS_io_submit,
        "uring-setup" => libc::SYS_io_uring_setup,
        "uring-enter" => libc::SYS_io_uring_enter,
        "uring-register" => libc::SYS_io_uring_register,
        "ptrace" => libc::SYS_ptrace,
        "process-vm" => libc::SYS_process_vm_writev,
        "pidfd-getfd" => libc::SYS_pidfd_getfd,
        "socket" => libc::SYS_socket,
        "socketpair" => libc::SYS_socketpair,
        "recvmsg" => libc::SYS_recvmsg,
        "sendmsg" => libc::SYS_sendmsg,
        "shmat" => libc::SYS_shmat,
        "mount" => libc::SYS_mount,
        "unshare" => libc::SYS_unshare,
        "bpf" => libc::SYS_bpf,
        "userfaultfd" => libc::SYS_userfaultfd,
        "unknown" => 9999,
        "seccomp-listener" | "seccomp-unsynced" => libc::SYS_seccomp,
        "shared-after" => libc::SYS_mmap,
        "fcntl-async" => libc::SYS_fcntl,
        "ioctl-write" => libc::SYS_ioctl,
        _ => panic!("unknown fixture mode"),
    };
    if matches!(mode, "fork" | "vfork" | "clone" | "clone3") {
        let result = unsafe { raw_creation_probe(nr) };
        assert_eq!(result, -(libc::EPERM as libc::c_long), "{mode}");
        return;
    }
    let result = unsafe {
        match mode {
            "shared-after" => libc::syscall(
                nr,
                0_usize,
                4096_usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            ),
            "seccomp-listener" => libc::syscall(
                nr,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                0_usize,
            ),
            "seccomp-unsynced" => libc::syscall(nr, libc::SECCOMP_SET_MODE_FILTER, 0, 0_usize),
            "fcntl-async" => libc::syscall(nr, 0, libc::F_SETFL, libc::O_ASYNC),
            "ioctl-write" => libc::syscall(nr, 0, libc::FIONBIO, 0_usize),
            _ => libc::syscall(nr, 0_usize, 0_usize, 0_usize, 0_usize, 0_usize, 0_usize),
        }
    };
    assert_eq!(result, -1, "{mode}");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM),
        "{mode}"
    );
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
fn main() {
    assert!(execution_profile::ExecutionProfile::enter().is_err());
    println!("unsupported architecture correctly denies receiver admission; no native acceptance");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("Linux execution-profile fixture not applicable; no native acceptance");
}
