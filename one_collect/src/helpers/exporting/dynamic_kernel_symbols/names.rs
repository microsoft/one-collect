// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Names the kernel gives dynamic kernel code in `/proc/kallsyms` and
//! `PERF_RECORD_KSYMBOL` records, and how exported names are formed from
//! them.

use super::DynamicKernelSymbolKind;

/// Module `/proc/kallsyms` reports for BPF code. Also the mapping file name
/// of exported BPF generations.
pub(crate) const BPF_MODULE: &str = "[bpf]";

/// Module given to dynamic kernel code that is not BPF.
pub(crate) const KERNEL_MODULE: &str = "[kernel]";

/// Prefix of JIT compiled BPF program names: `bpf_prog_<tag>[_<name>]`.
pub(crate) const BPF_PROG_PREFIX: &str = "bpf_prog_";

/// Prefix of BPF trampoline names.
pub(crate) const BPF_TRAMPOLINE_PREFIX: &str = "bpf_trampoline_";

/// Prefix of BPF dispatcher names.
pub(crate) const BPF_DISPATCHER_PREFIX: &str = "bpf_dispatcher_";

/// Length of a BPF program tag in hex digits.
const BPF_TAG_HEX_LEN: usize = 16;

/// Exported names are `<module> <function>`, matching `/proc/kallsyms`.
pub(crate) fn qualified_name(module: &str, function: &str) -> String {
    format!("{} {}", module, function)
}

/// The function part of a qualified BPF name, or `None` if `name` is not
/// in the BPF module.
pub(crate) fn bpf_function_name(name: &str) -> Option<&str> {
    name.strip_prefix(BPF_MODULE)?.strip_prefix(' ')
}

/// The program tag of a qualified `[bpf] bpf_prog_<tag>[_<name>]` name.
pub(crate) fn bpf_identity_tag(name: &str) -> Option<&str> {
    let rest = bpf_function_name(name)?.strip_prefix(BPF_PROG_PREFIX)?;
    let tag = rest.get(..BPF_TAG_HEX_LEN)?;
    if tag.bytes().all(|byte| byte.is_ascii_hexdigit()) &&
        (rest.len() == BPF_TAG_HEX_LEN || rest.as_bytes()[BPF_TAG_HEX_LEN] == b'_') {
        Some(tag)
    } else {
        None
    }
}

impl DynamicKernelSymbolKind {
    /// The module `/proc/kallsyms` reports for code of this kind named
    /// `function`.
    pub(crate) fn module_name(self, function: &str) -> &'static str {
        match self {
            Self::Bpf => BPF_MODULE,
            Self::OutOfLine if function.starts_with(BPF_TRAMPOLINE_PREFIX) ||
                function.starts_with(BPF_DISPATCHER_PREFIX) => BPF_MODULE,
            _ => KERNEL_MODULE,
        }
    }
}
