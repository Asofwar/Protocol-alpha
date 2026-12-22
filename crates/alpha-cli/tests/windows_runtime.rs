//! `alpha.exe` starts on a Windows without the Visual C++ Redistributable:
//! the C runtime is linked into the program (`ROADMAP.md` T-24.6).
#![cfg(all(windows, target_env = "msvc"))]

/// Looks for the name of a DLL in the program. The import table keeps the
/// names as plain ASCII; their case is up to the linker.
fn mentions(program: &[u8], dll: &str) -> bool {
    program
        .windows(dll.len())
        .any(|part| part.eq_ignore_ascii_case(dll.as_bytes()))
}

#[test]
fn the_program_needs_no_visual_cpp_redistributable() {
    let program = std::fs::read(env!("CARGO_BIN_EXE_alpha")).unwrap();
    // A DLL every Windows program imports: the search does find imports.
    assert!(mentions(&program, "kernel32.dll"));
    for dll in ["vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"] {
        assert!(!mentions(&program, dll), "alpha.exe imports {dll}");
    }
}

/// Flags of a `[target]` section replace those of `[build]`, so the Windows
/// section of `.cargo/config.toml` has to repeat them.
#[test]
#[allow(unexpected_cfgs, clippy::assertions_on_constants)]
fn the_windows_build_keeps_the_common_flags() {
    assert!(
        cfg!(poly1305_force_soft),
        "poly1305_force_soft is lost in .cargo/config.toml"
    );
}
