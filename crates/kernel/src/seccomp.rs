//! seccomp-BPF filter for the Linux process sandbox.
//!
//! Linux analogue: `kernel/seccomp.c`. The filter is a *default-allow,
//! deny-dangerous* list: the namespace and mount layout built by the launcher
//! (see [`crate::process_sandbox`]) is the primary confinement, and this
//! filter removes the syscalls a confined command could use to rearrange that
//! layout, inspect other processes, or reach kernel attack surface that a
//! build or test command never needs.
//!
//! The program is compiled with the `seccompiler` crate and handed to
//! bubblewrap through `--seccomp <fd>`, which installs it (after setting
//! `no_new_privs`) immediately before `execve` of the confined command.

use std::collections::BTreeMap;

use seccompiler::{
    sock_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

/// Syscalls refused unconditionally with `EPERM`, as `(name, number)` pairs
/// for the build target architecture.
pub const DENIED_SYSCALLS: &[(&str, i64)] = &[
    // Process inspection and cross-process memory access.
    ("ptrace", libc::SYS_ptrace),
    ("process_vm_readv", libc::SYS_process_vm_readv),
    ("process_vm_writev", libc::SYS_process_vm_writev),
    // Mount table and filesystem-root manipulation (classic and new mount API).
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("pivot_root", libc::SYS_pivot_root),
    ("chroot", libc::SYS_chroot),
    ("open_tree", libc::SYS_open_tree),
    ("move_mount", libc::SYS_move_mount),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("fspick", libc::SYS_fspick),
    ("mount_setattr", libc::SYS_mount_setattr),
    // File-handle based access that bypasses path confinement.
    ("open_by_handle_at", libc::SYS_open_by_handle_at),
    ("name_to_handle_at", libc::SYS_name_to_handle_at),
    // Namespace creation and entry.
    ("unshare", libc::SYS_unshare),
    ("setns", libc::SYS_setns),
    // Kernel image, modules, and system state.
    ("kexec_load", libc::SYS_kexec_load),
    ("kexec_file_load", libc::SYS_kexec_file_load),
    ("init_module", libc::SYS_init_module),
    ("finit_module", libc::SYS_finit_module),
    ("delete_module", libc::SYS_delete_module),
    ("reboot", libc::SYS_reboot),
    ("swapon", libc::SYS_swapon),
    ("swapoff", libc::SYS_swapoff),
    ("acct", libc::SYS_acct),
    ("syslog", libc::SYS_syslog),
    ("quotactl", libc::SYS_quotactl),
    ("settimeofday", libc::SYS_settimeofday),
    ("clock_settime", libc::SYS_clock_settime),
    ("clock_adjtime", libc::SYS_clock_adjtime),
    ("adjtimex", libc::SYS_adjtimex),
    // Kernel attack surface with no use in a build/test command.
    ("bpf", libc::SYS_bpf),
    ("perf_event_open", libc::SYS_perf_event_open),
    ("userfaultfd", libc::SYS_userfaultfd),
    // Kernel keyrings are not namespaced by the launcher.
    ("keyctl", libc::SYS_keyctl),
    ("add_key", libc::SYS_add_key),
    ("request_key", libc::SYS_request_key),
];

/// `clone(2)` flags that create a new namespace. A `clone` carrying any of
/// them is refused, closing the `unshare` equivalent.
const NAMESPACE_CLONE_FLAGS: &[libc::c_int] = &[
    libc::CLONE_NEWNS,
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWNET,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUTS,
    libc::CLONE_NEWCGROUP,
    // CLONE_NEWTIME; not exported by every libc version.
    0x0000_0080,
];

/// `clone3` has the same number on every architecture that has it.
const SYS_CLONE3: u32 = 435;
/// Bit set in the syscall number by the x86-64 x32 ABI.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

fn compile_error(error: impl std::fmt::Display) -> String {
    format!("seccomp filter could not be compiled: {error}")
}

/// Compile the sandbox filter for the build target architecture.
///
/// Semantics of the returned program:
/// - a syscall made through a foreign ABI of the same kernel (x32 on x86-64)
///   or `clone3` returns `ENOSYS`; `clone3` cannot be argument-filtered by
///   classic BPF, and `ENOSYS` makes libc fall back to `clone`;
/// - a syscall made under a different audit architecture (for example i386
///   `int 0x80` on x86-64) kills the process;
/// - every syscall in [`DENIED_SYSCALLS`], and `clone` with a namespace flag,
///   returns `EPERM`;
/// - everything else is allowed.
pub fn sandbox_filter() -> Result<BpfProgram, String> {
    let arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| compile_error("unsupported architecture"))?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = DENIED_SYSCALLS
        .iter()
        .map(|(_, number)| (*number, Vec::new()))
        .collect();
    let mut clone_rules = Vec::with_capacity(NAMESPACE_CLONE_FLAGS.len());
    for flag in NAMESPACE_CLONE_FLAGS {
        // Flags are a bit set, so the value is reinterpreted, not widened.
        let flag = u64::from(*flag as u32);
        clone_rules.push(
            SeccompRule::new(vec![SeccompCondition::new(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )
            .map_err(compile_error)?])
            .map_err(compile_error)?,
        );
    }
    rules.insert(libc::SYS_clone, clone_rules);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(compile_error)?;
    let compiled: BpfProgram = filter.try_into().map_err(compile_error)?;

    let enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
    let mut program = vec![
        // A = seccomp_data.nr
        instruction(BPF_LD_W_ABS, 0, 0, 0),
        // x32 ABI: jump to the ENOSYS return.
        instruction(BPF_JMP_JGE_K, 1, 0, X32_SYSCALL_BIT),
        // clone3: fall through to ENOSYS; otherwise skip to the compiled filter.
        instruction(BPF_JMP_JEQ_K, 0, 1, SYS_CLONE3),
        instruction(BPF_RET_K, 0, 0, enosys),
    ];
    program.extend(compiled);
    Ok(program)
}

fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// Serialize a program as the raw `struct sock_filter` array bubblewrap reads
/// from its `--seccomp` descriptor.
pub fn serialize(program: &[sock_filter]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(program.len() * 8);
    for instruction in program {
        bytes.extend_from_slice(&instruction.code.to_ne_bytes());
        bytes.push(instruction.jt);
        bytes.push(instruction.jf);
        bytes.extend_from_slice(&instruction.k.to_ne_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_compiles_and_serializes_to_whole_instructions() {
        let program = sandbox_filter().expect("filter compiles on a supported architecture");
        // Classic BPF programs are limited to 4096 instructions.
        assert!(program.len() > 4 && program.len() < 4096);
        assert_eq!(serialize(&program).len(), program.len() * 8);
        assert_eq!(program[3].k, SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
    }

    #[test]
    fn required_syscalls_are_on_the_deny_list() {
        for required in [
            "ptrace",
            "mount",
            "umount2",
            "pivot_root",
            "kexec_load",
            "kexec_file_load",
            "bpf",
            "perf_event_open",
            "keyctl",
            "add_key",
            "request_key",
            "unshare",
            "setns",
            "reboot",
            "swapon",
            "swapoff",
            "init_module",
            "finit_module",
            "delete_module",
            "userfaultfd",
            "process_vm_readv",
            "process_vm_writev",
            "open_by_handle_at",
        ] {
            assert!(
                DENIED_SYSCALLS.iter().any(|(name, _)| *name == required),
                "{required} must be denied"
            );
        }
    }
}
