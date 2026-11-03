//! Synchronous local receiver profile. This is not provider/handshake admission.
//!
//! The caller must be the source-bound fresh CLI entry, before capability reads
//! or other work. A task/fd/map census cannot discover previously detached work.
//! Fresh exec and the admitted executable/loader establish that provenance; this
//! module rejects observable inherited state and prevents later work creation.
//! Ancestor policy must also be trusted: syscall emulation/ptrace can falsify
//! arbitrary effects. Readback below catches false-success installation; it is
//! not attestation of hostile ancestors or provider execution identity.
//! Primary semantics: https://docs.kernel.org/userspace-api/seccomp_filter.html
//! and https://github.com/torvalds/linux/blob/master/fs/exec.c (begin_new_exec).
use std::io;
#[cfg(target_arch = "x86_64")]
use std::{
    fs,
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
};

pub(super) struct ExecutionProfile {
    _private: (),
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "revvault_service_execution_profile_denied",
    )
}

#[cfg(target_arch = "x86_64")]
fn bounded(path: &str) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(2_097_153)
        .read_to_string(&mut text)?;
    if text.len() > 2_097_152 {
        return Err(denied());
    }
    Ok(text)
}

#[cfg(target_arch = "x86_64")]
fn inspect() -> io::Result<()> {
    let pid = unsafe { libc::getpid() };
    if unsafe { libc::syscall(libc::SYS_gettid) } != pid as libc::c_long {
        return Err(denied());
    }
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c"/proc/self".as_ptr(), &mut stat) } != 0
        || stat.f_type != libc::PROC_SUPER_MAGIC
    {
        return Err(denied());
    }
    let tasks = fs::read_dir("/proc/self/task")?.collect::<io::Result<Vec<_>>>()?;
    if tasks.len() != 1 || tasks[0].file_name() != pid.to_string().as_str() {
        return Err(denied());
    }
    if !bounded(&format!("/proc/self/task/{pid}/children"))?
        .trim()
        .is_empty()
    {
        return Err(denied());
    }
    let status = bounded("/proc/self/status")?;
    if status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .map(str::trim)
        != Some("0")
    {
        return Err(denied());
    }
    // Reject all SHARED mappings, including currently read-only ones that could
    // otherwise be upgraded with mprotect. PRIVATE/COW executable maps are fine.
    for line in bounded("/proc/self/maps")?.lines() {
        let permissions = line.split_whitespace().nth(1).ok_or_else(denied)?;
        if permissions.len() != 4 || permissions.as_bytes()[3] != b'p' {
            return Err(denied());
        }
    }
    // Iteration's own directory handle is accepted; sockets, device channels and
    // anonymous-inode descriptors (including io_uring/userfaultfd) are not.
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let target = fs::read_link(entry.path())?;
        if target
            .as_os_str()
            .as_encoded_bytes()
            .starts_with(b"anon_inode:")
        {
            return Err(denied());
        }
        let fd: i32 = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(denied)?;
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || flags & libc::O_ASYNC != 0 {
            return Err(denied());
        }
        let metadata = fs::metadata(entry.path())?;
        let kind = metadata.file_type();
        if !(kind.is_file()
            || kind.is_dir()
            || kind.is_fifo()
            || (kind.is_char_device()
                && libc::major(metadata.rdev()) == 1
                && libc::minor(metadata.rdev()) == 3))
        {
            return Err(denied());
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FilterState {
    no_new_privs: u32,
    mode: u32,
    filters: u32,
}

#[cfg(target_arch = "x86_64")]
impl FilterState {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        fn field(text: &str, prefix: &str) -> io::Result<u32> {
            let mut values = text.lines().filter_map(|line| line.strip_prefix(prefix));
            let value = values.next().ok_or_else(denied)?.trim();
            if values.next().is_some()
                || value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(denied());
            }
            value.parse().map_err(|_| denied())
        }
        let state = Self {
            no_new_privs: field(text, "NoNewPrivs:")?,
            mode: field(text, "Seccomp:")?,
            filters: field(text, "Seccomp_filters:")?,
        };
        if state.no_new_privs > 1
            || !matches!(state.mode, 0 | 2)
            || (state.mode == 0) != (state.filters == 0)
        {
            return Err(denied());
        }
        Ok(state)
    }

    fn read() -> io::Result<Self> {
        Self::parse(&bounded("/proc/self/status")?)
    }

    pub(super) fn verifies_installation_after(&self, before: &Self) -> bool {
        self.no_new_privs == 1
            && self.mode == 2
            && before.filters.checked_add(1) == Some(self.filters)
    }
}

impl ExecutionProfile {
    pub(super) fn enter() -> io::Result<Self> {
        #[cfg(not(target_arch = "x86_64"))]
        {
            Err(denied())
        }
        #[cfg(target_arch = "x86_64")]
        {
            inspect()?;
            install()?;
            // TSYNC closes creation races before the final census. Admission is
            // withheld until both inspections and irreversible installation pass.
            inspect()?;
            Ok(Self { _private: () })
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}
#[cfg(target_arch = "x86_64")]
fn load(offset: u32) -> libc::sock_filter {
    instruction(0x20, 0, 0, offset)
}
#[cfg(target_arch = "x86_64")]
fn equal(value: u32, yes: u8, no: u8) -> libc::sock_filter {
    instruction(0x15, yes, no, value)
}
#[cfg(target_arch = "x86_64")]
fn result(value: u32) -> libc::sock_filter {
    instruction(0x06, 0, 0, value)
}
#[cfg(target_arch = "x86_64")]
fn filter() -> Vec<libc::sock_filter> {
    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut f = vec![
        load(4),
        equal(0xc000003e, 1, 0),
        result(libc::SECCOMP_RET_KILL_PROCESS),
        load(0),
        instruction(0x45, 0, 1, 0x40000000),
        result(libc::SECCOMP_RET_KILL_PROCESS),
    ];
    // No networking/delegation is admitted. Future synchronous rendezvous must
    // extend this same reviewed profile; it cannot switch off the filter.
    let allowed = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_close,
        libc::SYS_close_range,
        libc::SYS_open,
        libc::SYS_openat,
        libc::SYS_lseek,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_getdents64,
        libc::SYS_getcwd,
        libc::SYS_readlink,
        libc::SYS_readlinkat,
        libc::SYS_access,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_ftruncate,
        libc::SYS_mkdir,
        libc::SYS_mkdirat,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_unlinkat,
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_chmod,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_chown,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_flock,
        libc::SYS_dup,
        libc::SYS_dup2,
        libc::SYS_dup3,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_futex,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getgroups,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_timer_delete,
        libc::SYS_timer_gettime,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    for nr in allowed {
        f.extend([equal(nr as u32, 0, 1), result(ALLOW)]);
    }
    // mmap must remain PRIVATE/COW. Reject shared mappings regardless of PROT.
    f.extend([
        equal(libc::SYS_mmap as u32, 0, 5),
        load(40),
        instruction(0x54, 0, 0, libc::MAP_TYPE as u32),
        equal(libc::MAP_PRIVATE as u32, 0, 1),
        result(ALLOW),
        result(DENY),
    ]);
    // Only an additive thread-synchronized filter is installable. No listener,
    // user-notification operation, tracing operation or profile weakening API.
    f.extend([
        equal(libc::SYS_seccomp as u32, 0, 7),
        load(16),
        equal(libc::SECCOMP_SET_MODE_FILTER, 0, 4),
        load(24),
        equal(libc::SECCOMP_FILTER_FLAG_TSYNC as u32, 0, 2),
        result(ALLOW),
        result(DENY),
        result(DENY),
    ]);
    // libc terminal detection is read-only; all other ioctl device/delegation
    // interfaces remain denied. Inherited terminals themselves fail admission.
    f.extend([
        equal(libc::SYS_ioctl as u32, 0, 4),
        load(24),
        equal(libc::TCGETS as u32, 0, 1),
        result(ALLOW),
        result(DENY),
    ]);
    // Limit fcntl to descriptor flags and nonblocking status (never O_ASYNC).
    f.extend([
        equal(libc::SYS_fcntl as u32, 0, 13),
        load(24),
        equal(libc::F_GETFD as u32, 8, 0),
        equal(libc::F_SETFD as u32, 7, 0),
        equal(libc::F_GETFL as u32, 6, 0),
        equal(libc::F_DUPFD_CLOEXEC as u32, 5, 0),
        equal(libc::F_SETFL as u32, 0, 5),
        load(32),
        instruction(0x45, 3, 0, libc::O_ASYNC as u32),
        result(ALLOW),
        result(DENY),
        result(ALLOW),
        result(DENY),
        result(DENY),
    ]);
    f.push(result(DENY));
    f
}

#[cfg(target_arch = "x86_64")]
fn install() -> io::Result<()> {
    // Linux 5.9+ exposes actual attached-filter count. Missing support denies;
    // a return code alone can be spoofed by an inherited ERRNO|0 filter.
    let before = FilterState::read()?;
    let mut instructions = filter();
    let program = libc::sock_fprog {
        len: instructions.len().try_into().map_err(|_| denied())?,
        filter: instructions.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(denied());
    }
    if unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &program,
        )
    } != 0
    {
        return Err(denied());
    }
    if !FilterState::read()?.verifies_installation_after(&before) {
        return Err(denied());
    }
    Ok(())
}
