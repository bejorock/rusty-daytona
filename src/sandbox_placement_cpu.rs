//! Typed CPU architecture selection for partial Linux sandbox creation.

/// Known CPU architecture requests accepted by the pinned Python client.
///
/// This closed Rust type does not model the API contract's open enum, and a
/// requested architecture is not evidence of the hardware actually assigned.
/// Unknown strings cannot be supplied through this type:
///
/// ```compile_fail
/// use rusty_daytona::SandboxCreateCpuArchitecture;
/// let _: SandboxCreateCpuArchitecture = "riscv64";
/// ```
///
/// This request type does not provide a string deserialization API:
///
/// ```compile_fail
/// use rusty_daytona::SandboxCreateCpuArchitecture;
/// let _: SandboxCreateCpuArchitecture = serde_json::from_str("\"amd64\"").unwrap();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxCreateCpuArchitecture {
    Amd64,
    Arm64,
}
