# Contributing

This project welcomes contributions and suggestions. Most contributions require you to
agree to a Contributor License Agreement (CLA) declaring that you have the right to,
and actually do, grant us the rights to use your contribution. For details, visit
https://cla.microsoft.com.

When you submit a pull request, a CLA-bot will automatically determine whether you need
to provide a CLA and decorate the PR appropriately (e.g., label, comment). Simply follow the
instructions provided by the bot. You will only need to do this once across all repositories using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/)
or contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.

## Development Setup

### Prerequisites

To build and test this repository, you need:

- [Rust](https://rustup.rs/) (latest stable version recommended)
- A Linux or Windows development environment
- On Linux: Development packages for your distribution (typically build-essential on Ubuntu/Debian)

### Building the Project

This repository contains multiple Rust crates:

- `one_collect/` - Main library for event and profiling data collection
- `record-trace/` - Command-line tool built on top of one_collect

To build the main library:

```bash
cd one_collect
cargo build
```

To build the command-line tool:

```bash
cd record-trace
cargo build
```

### Versioning

Versioning is controlled per crate by `[package].version` in each crate's
`Cargo.toml`. The versions are kept in sync across all four crates, with
`one_collect/Cargo.toml` providing the authoritative major and minor versions
for official builds. Public builds use `MAJOR.MINOR.0-dev`, so local builds,
including `record-trace --version`, retain the `-dev` suffix.

To change the major or minor version, submit a GitHub pull request updating the
package versions in all four manifests together:

- `one_collect/Cargo.toml`
- `record-trace/Cargo.toml`
- `record-trace/engine/Cargo.toml`
- `record-trace/ffi/Cargo.toml`

Update the corresponding package entries in all four `Cargo.lock` files as part
of the same change; CI builds with `--locked`.

Official builds read the major and minor versions from `one_collect/Cargo.toml`
and generate the patch version in the build pipeline. They stamp the crate
versions in the build checkout without changing the public development versions.
An official build that does not change the major or minor version needs no
versioning pull request.

### Running Tests

To run tests for the main library:

```bash
cd one_collect
cargo test
```

To run tests for the command-line tool:

```bash
cd record-trace
cargo test
```

Note: Some tests may be ignored on certain platforms or require specific permissions (especially tests that interact with perf events on Linux or ETW on Windows). These tests can be run locally with appropriate permissions (e.g. sudo, elevated).

### Platform-Specific Notes

#### Linux Development

On Linux, this framework primarily uses the perf events facility. When running one-collect to capture traces and resolve symbols, some functionality may require:

- Root privileges for certain perf events
- Kernel headers installed
- Debug symbols for better stack unwinding

#### Windows Development

On Windows, this framework uses ETW (Event Tracing for Windows). Ordinary
real-time sessions require ETW session permissions, which can be provided by
Performance Log Users membership instead of an elevated administrator process,
subject to session and provider ACLs. System kernel tracing additionally requires
the system-profile privilege and appropriate access to the system providers.
The library does not elevate the process or grant permissions. ETW integration
tests remain ignored by default; the complete suite requires elevation because
it also installs a test manifest.

### Architecture Overview

For proposed guidance on optional capabilities and their dependencies, see the
[Cargo feature design guidelines](docs/cargo-features-design.md).

This framework is highly composable and built around event pipelines:

- Events contain format details for decoding data
- When data arrives, registered closures are executed
- Base pipelines expose key events for building additional functionality
- The exporting pipeline is built on top of these base events

The framework supports callstack unwinding using live DWARF decoding on x64 Linux, with support for anonymous code sections from JIT compilers like C# and Java. On Windows, the framework uses the built-in Windows unwind functions for x64.