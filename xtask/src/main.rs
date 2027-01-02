use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Clone, Copy)]
struct AbiSpec {
    dir_name: &'static str,
    arch_dir: &'static str,
    clang_target: &'static str,
    extra_defs: &'static [&'static str],
}

const ABIS: &[AbiSpec] = &[
    AbiSpec {
        dir_name: "x86_64-sysv",
        arch_dir: "x86_64",
        clang_target: "x86_64-unknown-linux-gnu",
        extra_defs: &["S2N_BN_HIDE_SYMBOLS=1"],
    },
    AbiSpec {
        dir_name: "x86_64-win64",
        arch_dir: "x86_64",
        clang_target: "x86_64-pc-windows-msvc",
        extra_defs: &["S2N_BN_HIDE_SYMBOLS=1", "WINDOWS_ABI=1"],
    },
    AbiSpec {
        dir_name: "x86_64-macho",
        arch_dir: "x86_64",
        clang_target: "x86_64-apple-darwin",
        extra_defs: &["S2N_BN_HIDE_SYMBOLS=1"],
    },
    AbiSpec {
        dir_name: "aarch64-elf",
        arch_dir: "aarch64",
        clang_target: "aarch64-unknown-linux-gnu",
        extra_defs: &["S2N_BN_HIDE_SYMBOLS=1"],
    },
    AbiSpec {
        dir_name: "aarch64-macho",
        arch_dir: "aarch64",
        clang_target: "aarch64-apple-darwin",
        extra_defs: &["S2N_BN_HIDE_SYMBOLS=1"],
    },
    AbiSpec {
        dir_name: "aarch64-win64",
        arch_dir: "aarch64",
        clang_target: "aarch64-pc-windows-msvc",
        extra_defs: &["S2N_BN_HIDE_SYMBOLS=1"],
    },
];

fn repo_root() -> Result<PathBuf, String> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root".to_owned())
}

fn find_clang() -> String {
    if let Ok(cc) = env::var("CLANG") {
        return cc;
    }
    if cfg!(windows) {
        let default_win = Path::new(r"C:\Program Files\LLVM\bin\clang.exe");
        if default_win.is_file() {
            return default_win.display().to_string();
        }
    }
    "clang".to_owned()
}

fn collect_asm_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("read_dir entry in {}: {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_asm_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("S") {
            out.push(path);
        }
    }
    Ok(())
}

// Without `.purgem`, multiple `global_asm!` blocks in one CGU collide on shared macro names.
fn extract_macro_names(asm: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    for raw_line in asm.lines() {
        for stmt in raw_line.split(';') {
            let trimmed = stmt.trim();
            if let Some(rest) = trimmed.strip_prefix(".macro")
                && rest.starts_with(char::is_whitespace)
                && let Some(name) = rest.split_whitespace().next()
            {
                let clean = name.trim_end_matches(',');
                if !clean.is_empty() {
                    names.insert(clean.to_owned());
                }
            }
        }
    }
    names.into_iter().collect()
}

// Multiple `global_asm!` blocks in one CGU share one label namespace, so `.L*` / Mach-O `L_*` labels would collide.
fn namespace_local_labels(asm: &str, file_tag: &str, is_macho: bool) -> String {
    let bytes = asm.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 16);
    let mut i = 0usize;

    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$';
    let is_label_cont = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'\\';

    while i < len {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < len {
                let b = bytes[i];
                i += 1;
                if b == b'\\' && i < len {
                    i += 1;
                } else if b == b'"' {
                    break;
                }
            }
            out.push_str(&asm[start..i]);
            continue;
        }

        let prev_is_ident = i > 0 && is_ident(bytes[i - 1]);
        if !prev_is_ident
            && i + 2 < len
            && bytes[i] == b'.'
            && bytes[i + 1] == b'L'
            && is_label_cont(bytes[i + 2])
        {
            out.push_str(if is_macho { "L_" } else { ".L_" });
            out.push_str(file_tag);
            out.push('_');
            i += 2;
            continue;
        }
        if is_macho
            && !prev_is_ident
            && i + 2 < len
            && bytes[i] == b'L'
            && bytes[i + 1] == b'_'
            && is_label_cont(bytes[i + 2])
        {
            out.push_str("L_");
            out.push_str(file_tag);
            out.push('_');
            i += 2;
            continue;
        }

        let ch = asm[i..].chars().next().expect("invariant: i < len");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// Separate `.S` files reuse non-`.L` private labels (e.g. `a2_q` in ML-KEM & ML-DSA) that collide in one CGU.
fn namespace_private_labels(asm: &str, file_tag: &str, is_macho: bool) -> String {
    let mut globals = BTreeSet::new();
    for raw_line in asm.lines() {
        for stmt in raw_line.split(';') {
            let trimmed = stmt.trim();
            let rest = trimmed
                .strip_prefix(".globl")
                .or_else(|| trimmed.strip_prefix(".global"));
            if let Some(rest) = rest
                && rest.starts_with(char::is_whitespace)
                && let Some(sym) = rest.split_whitespace().next()
            {
                globals.insert(sym.trim_end_matches(',').to_owned());
            }
        }
    }

    let mut privates = BTreeSet::new();
    for raw_line in asm.lines() {
        for stmt in raw_line.split(';') {
            let trimmed = stmt.trim();
            if let Some(colon) = trimmed.find(':') {
                let cand = &trimmed[..colon];
                let mut chars = cand.chars();
                let valid = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
                    && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
                if valid
                    && !globals.contains(cand)
                    && !cand.starts_with("turkey_")
                    && !cand.starts_with("_turkey_")
                    && !(is_macho && cand.starts_with("L_"))
                {
                    privates.insert(cand.to_owned());
                }
            }
        }
    }

    if privates.is_empty() {
        return asm.to_owned();
    }

    let prefix = if is_macho { "L_" } else { ".L_" };
    let bytes = asm.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 16);
    let mut i = 0usize;

    let is_prev_ident =
        |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$' || b == b'\\';
    let is_next_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$';

    while i < len {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < len {
                let b = bytes[i];
                i += 1;
                if b == b'\\' && i < len {
                    i += 1;
                } else if b == b'"' {
                    break;
                }
            }
            out.push_str(&asm[start..i]);
            continue;
        }

        let prev_is_ident = i > 0 && is_prev_ident(bytes[i - 1]);
        if !prev_is_ident && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let next_is_ident = i < len && is_next_ident(bytes[i]);
            let ident = &asm[start..i];
            if !next_is_ident && privates.contains(ident) {
                out.push_str(prefix);
                out.push_str(file_tag);
                out.push('_');
                out.push_str(ident);
            } else {
                out.push_str(ident);
            }
            continue;
        }

        let ch = asm[i..].chars().next().expect("invariant: i < len");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn finalize_asm(raw: &str, src_rel: &str, file_tag: &str, abi: &AbiSpec) -> String {
    let is_macho = abi.dir_name.ends_with("macho");
    let namespaced = namespace_local_labels(raw, file_tag, is_macho);
    let namespaced = namespace_private_labels(&namespaced, file_tag, is_macho);
    let mut out = String::with_capacity(namespaced.len() + 512);
    out.push_str("// @generated by `cargo run -p xtask -- gen-asm` from ");
    out.push_str(src_rel);
    out.push_str(" (");
    out.push_str(abi.dir_name);
    out.push_str("). Do not edit.\n");

    let mut prev_blank = false;
    for line in namespaced.lines() {
        let trimmed = line.trim();
        // Rust `global_asm!(..., options(raw))` defaults to Intel syntax; stripping
        // redundant `.intel_syntax noprefix` avoids `bad_asm_style` warnings.
        if trimmed == ".intel_syntax noprefix" {
            continue;
        }
        if trimmed.is_empty() {
            if !prev_blank {
                out.push('\n');
                prev_blank = true;
            }
            continue;
        }
        prev_blank = false;
        out.push_str(line.trim_end());
        out.push('\n');
    }

    let macros = extract_macro_names(&out);
    if !macros.is_empty() {
        out.push('\n');
        for name in macros {
            out.push_str(".purgem ");
            out.push_str(&name);
            out.push('\n');
        }
    }

    // LLVM requires every `global_asm!` block to end in the `.text` section.
    out.push_str("\n.text\n");
    out
}

fn run_gen_asm() -> Result<(), String> {
    let root = repo_root()?;
    let asm_src = root.join("asm-src");
    let asm_gen = root.join("crates").join("turkey").join("asm-gen");
    let clang = find_clang();

    let mut count = 0usize;
    for abi in ABIS {
        let arch_src = asm_src.join(abi.arch_dir);
        let mut files = Vec::new();
        collect_asm_files(&arch_src, &mut files)?;
        if files.is_empty() {
            continue;
        }

        let abi_out = asm_gen.join(abi.dir_name);
        fs::create_dir_all(&abi_out)
            .map_err(|e| format!("create_dir_all {}: {e}", abi_out.display()))?;

        for src in files {
            let rel_arch = src
                .strip_prefix(&arch_src)
                .map_err(|e| format!("strip_prefix: {e}"))?;
            let mut dst = abi_out.join(rel_arch);
            dst.set_extension("s");
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
            }

            let mut cmd = Command::new(&clang);
            cmd.arg("-E")
                .arg("-P")
                .arg("-x")
                .arg("assembler-with-cpp")
                .arg(format!("--target={}", abi.clang_target))
                .arg("-I")
                .arg(&arch_src);
            if let Some(src_parent) = src.parent() {
                cmd.arg("-I").arg(src_parent);
            }
            for def in abi.extra_defs {
                cmd.arg(format!("-D{def}"));
            }
            cmd.arg(&src);

            let output = cmd
                .output()
                .map_err(|e| format!("failed to run `{clang}`: {e}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!(
                    "clang -E failed for {} ({}):\n{stderr}",
                    src.display(),
                    abi.dir_name
                ));
            }

            let stdout = String::from_utf8(output.stdout)
                .map_err(|e| format!("non-UTF8 asm output for {}: {e}", src.display()))?;
            let src_rel = src
                .strip_prefix(&root)
                .unwrap_or(&src)
                .to_string_lossy()
                .replace('\\', "/");
            let file_tag: String = rel_arch
                .with_extension("")
                .to_string_lossy()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let final_asm = finalize_asm(&stdout, &src_rel, &file_tag, abi);
            fs::write(&dst, final_asm).map_err(|e| format!("write {}: {e}", dst.display()))?;
            count += 1;
        }
    }

    println!("gen-asm: generated {count} plain .s files under crates/turkey/asm-gen/");
    Ok(())
}

fn find_python() -> String {
    if let Ok(py) = env::var("PYTHON") {
        return py;
    }
    if cfg!(windows) {
        "python".to_owned()
    } else {
        "python3".to_owned()
    }
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("failed to start `{label}`: {e}"))?;
    if !status.success() {
        return Err(format!("`{label}` failed with {status}"));
    }
    Ok(())
}

fn run_wycheproof(extra_args: &[String]) -> Result<(), String> {
    let root = repo_root()?;
    let script = root.join("scripts").join("wycheproof.py");
    let py = find_python();
    let mut cmd = Command::new(&py);
    cmd.current_dir(&root).arg(&script).args(extra_args);
    run_checked(&mut cmd, "scripts/wycheproof.py")
}

fn run_verify(extra_args: &[String]) -> Result<(), String> {
    let mut quick = false;
    for arg in extra_args {
        if arg == "--quick" {
            quick = true;
        } else {
            return Err(format!("unknown verify argument: {arg}"));
        }
    }

    let root = repo_root()?;
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    run_checked(
        Command::new(&cargo)
            .current_dir(&root)
            .args(["fmt", "--all", "--", "--check"]),
        "cargo fmt --check",
    )?;
    run_checked(
        Command::new(&cargo).current_dir(&root).args([
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ]),
        "cargo clippy (default features)",
    )?;
    run_checked(
        Command::new(&cargo).current_dir(&root).args([
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ]),
        "cargo clippy (--all-features)",
    )?;
    run_checked(
        Command::new(&cargo).current_dir(&root).args([
            "check",
            "-p",
            "turkey",
            "--no-default-features",
        ]),
        "cargo check --no-default-features",
    )?;
    run_checked(
        Command::new(&cargo)
            .current_dir(&root)
            .args(["bench", "-p", "turkey", "--no-run"]),
        "cargo bench -p turkey --no-run",
    )?;
    run_checked(
        Command::new(&cargo).current_dir(&root).args([
            "test",
            "--workspace",
            "--all-features",
            "--release",
            "--",
            "--skip",
            "wycheproof_all_tiers",
        ]),
        "cargo test --workspace --all-features --release",
    )?;
    if !quick {
        run_wycheproof(&[])?;
    }
    Ok(())
}

fn run_ctgrind() -> Result<(), String> {
    let root = repo_root()?;
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    let output = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "test",
            "-p",
            "turkey",
            "--release",
            "--features",
            "ctgrind",
            "--test",
            "suite",
            "--no-run",
            "--message-format=json",
        ])
        .output()
        .map_err(|e| format!("failed to build suite test binary for ctgrind: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("ctgrind build failed:\n{stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut exe: Option<String> = None;
    for line in stdout.lines() {
        if !line.contains("\"compiler-artifact\"") || !line.contains("\"name\":\"suite\"") {
            continue;
        }
        if let Some(pos) = line.find("\"executable\":\"") {
            let rest = &line[pos + "\"executable\":\"".len()..];
            if let Some(end) = rest.find('"') {
                exe = Some(rest[..end].replace("\\\\", "\\"));
            }
        }
    }
    let exe = exe.ok_or_else(|| "could not locate compiled suite test binary".to_owned())?;

    let mut cmd = Command::new("valgrind");
    cmd.current_dir(&root)
        .env("TURKEY_CTGRIND_REQUIRE_VALGRIND", "1")
        .args([
            "--error-exitcode=1",
            "--track-origins=yes",
            "--leak-check=no",
            &exe,
            "ctgrind",
            "--test-threads=1",
            "--nocapture",
        ]);
    run_checked(&mut cmd, "valgrind ctgrind")
}

fn run_ct_trace() -> Result<(), String> {
    let root = repo_root()?;
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    let dr_root = env::var("DYNAMORIO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            root.join(".cache")
                .join("dynamorio")
                .join("DynamoRIO-Linux-11.92.20811")
        });
    let drrun = dr_root.join("bin64").join("drrun");
    if !drrun.is_file() {
        return Err(format!(
            "DynamoRIO `drrun` not found at {}; set DYNAMORIO_HOME or unpack DynamoRIO there",
            drrun.display()
        ));
    }

    let build_dir = root.join(".cache").join("dynamorio").join("build-x64");
    let client_so = build_dir.join("libct_trace.so");
    let client_src = root.join("tools").join("ct-trace");
    if !client_so.is_file() {
        run_checked(
            Command::new("cmake").current_dir(&root).args([
                "-S",
                &client_src.to_string_lossy(),
                "-B",
                &build_dir.to_string_lossy(),
                &format!("-DDynamoRIO_DIR={}", dr_root.join("cmake").display()),
            ]),
            "cmake configure ct-trace",
        )?;
    }
    run_checked(
        Command::new("cmake").current_dir(&root).args([
            "--build",
            &build_dir.to_string_lossy(),
            "-j",
        ]),
        "cmake build ct-trace",
    )?;

    let mut rustflags = env::var("RUSTFLAGS").unwrap_or_default();
    if !rustflags.is_empty() {
        rustflags.push(' ');
    }
    rustflags.push_str("-C link-arg=-Wl,--export-dynamic");

    let output = Command::new(&cargo)
        .current_dir(&root)
        .env("RUSTFLAGS", &rustflags)
        .args([
            "test",
            "-p",
            "turkey",
            "--release",
            "--test",
            "ct_trace",
            "--no-run",
            "--message-format=json",
        ])
        .output()
        .map_err(|e| format!("failed to build ct_trace test binary: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("ct_trace build failed:\n{stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut exe: Option<String> = None;
    for line in stdout.lines() {
        if !line.contains("\"compiler-artifact\"") || !line.contains("\"name\":\"ct_trace\"") {
            continue;
        }
        if let Some(pos) = line.find("\"executable\":\"") {
            let rest = &line[pos + "\"executable\":\"".len()..];
            if let Some(end) = rest.find('"') {
                exe = Some(rest[..end].replace("\\\\", "\\"));
            }
        }
    }
    let exe = exe.ok_or_else(|| "could not locate compiled ct_trace test binary".to_owned())?;

    let mut cmd = Command::new(&drrun);
    cmd.current_dir(&root).args([
        "-c",
        &client_so.to_string_lossy(),
        "--",
        &exe,
        "ct_trace_all_tiers",
        "--ignored",
        "--test-threads=1",
        "--nocapture",
    ]);
    run_checked(&mut cmd, "drrun ct-trace")
}

fn run_dudect(extra_args: &[String]) -> Result<(), String> {
    let root = repo_root()?;
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(&root)
        .args(["test", "-p", "turkey", "--release", "--test", "suite", "--"]);
    if extra_args.is_empty() {
        cmd.arg("dudect");
    } else {
        cmd.args(extra_args);
    }
    cmd.args(["--ignored", "--test-threads=1", "--nocapture"]);
    run_checked(&mut cmd, "cargo test --release --test suite -- dudect")
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let sub = args.next();
    let rest: Vec<String> = args.collect();
    let res = match sub.as_deref() {
        Some("gen-asm") => run_gen_asm(),
        Some("wycheproof") => run_wycheproof(&rest),
        Some("ctgrind") => run_ctgrind(),
        Some("ct-trace") => run_ct_trace(),
        Some("dudect") => run_dudect(&rest),
        Some("verify") => run_verify(&rest),
        _ => {
            eprintln!(
                "Usage: cargo run -p xtask -- <gen-asm | wycheproof [args...] | ctgrind | ct-trace | dudect [filter...] | verify [--quick]>"
            );
            return ExitCode::FAILURE;
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}
