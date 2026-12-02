// build.rs — feature `spark-core`: build the GNATprove-proved Ada core
// (spark-core/) as a static library and link it into the Rust binaries
// through the C ABI (Omnid.Capi). OpenBSD-only: the daemon builds on
// the target, where GNAT is installed (ports lang/gcc SUBPACKAGE=-ada).
//
// Recipe (measured on OpenBSD 8.0 / GNAT 16.1; see the
// spark-proof-spike skill for the Linux variant):
//   gnatmake -c -fPIC (closure of omnid-capi)  → objects + ALIs
//   gnatbind -n   (bare filename, .adb output) → binder unit for a
//                                                   foreign (Rust) main
//   egcc -c -fPIC (binder)  — egcc is the port's GCC (system cc lacks Ada)
//   egcc-ar rc libsparkcore.a  (binder object FIRST inside the archive,
//                              so the linker's pull-on-demand resolves
//                              adainit → core elaboration)
//   -l static=sparkcore -l static=gnat (adalib)
//
// The static libgnat works in a PIE main here because GNAT's OpenBSD
// runtime is built -fPIE (unlike the Linux toolchain's non-PIC runtime).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn run(cmd: &mut Command, what: &str) {
    println!("cargo:warning=spark-core: {what}");
    let status = cmd.status().unwrap_or_else(|e| {
        panic!("spark-core: failed to spawn {}: {e}", cmd.get_program().to_string_lossy());
    });
    if !status.success() {
        panic!("spark-core: {what} failed ({status})");
    }
}

fn find_adalib() -> PathBuf {
    // /usr/local/lib/gcc/x86_64-unknown-openbsd/<ver>/adalib
    let base = PathBuf::from("/usr/local/lib/gcc/x86_64-unknown-openbsd");
    let mut entries: Vec<_> = fs::read_dir(&base)
        .unwrap_or_else(|_| panic!("spark-core: GNAT runtime not found under {base:?} — is lang/gcc -ada installed?"))
        .filter_map(|e| e.ok())
        .map(|e| e.path().join("adalib"))
        .filter(|p| p.join("libgnat.a").exists())
        .collect();
    entries.sort();
    entries.pop().expect("spark-core: no adalib with libgnat.a found")
}

fn main() {
    if env::var_os("CARGO_FEATURE_SPARK_CORE").is_none() {
        return; // default build: nothing to do
    }

    let manifest = env::var("CARGO_MANIFEST_DIR").unwrap();
    let out_dir = env::var("OUT_DIR").unwrap();
    let adasrc = PathBuf::from(&manifest).join("spark-core/src");
    let build = PathBuf::from(&out_dir).join("spark-ada");
    let _ = fs::remove_dir_all(&build);
    fs::create_dir_all(&build).unwrap();

    if !adasrc.join("omnid-capi.ads").exists() {
        panic!("spark-core: {} is missing the Ada sources", adasrc.display());
    }

    // 1. Compile the closure (omnid-capi pulls the whole core).
    run(
        Command::new("gnatmake")
            .args(["-c", "-fPIC", "-gnat2022", "-D"])
            .arg(&build)
            .arg(format!("-I{}", adasrc.display()))
            .arg(adasrc.join("omnid-capi.adb")),
        "gnatmake (core closure)",
    );

    // 2. Binder for the foreign (Rust) main; gnatbind requires a bare
    //    output filename, so run it in the build dir.
    run(
        Command::new("gnatbind")
            .args(["-n", "-o", "b_sparkcore.adb", "omnid-capi.ali"])
            .current_dir(&build),
        "gnatbind (foreign main)",
    );
    run(
        Command::new("egcc")
            .args(["-c", "-fPIC", "-gnat2022", "b_sparkcore.adb"])
            .current_dir(&build),
        "egcc (binder unit)",
    );

    // 3. Archive with the binder object FIRST (pull-on-demand then
    //    resolves adainit -> core elaboration -> core units).
    let mut objects: Vec<PathBuf> = fs::read_dir(&build)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "o"))
        .collect();
    objects.sort_by_key(|p| {
        // binder first, then the rest alphabetically
        (p.file_name().unwrap() != "b_sparkcore.o", p.clone())
    });
    let archive = build.join("libsparkcore.a");
    run(
        Command::new("egcc-ar")
            .arg("rc")
            .arg(&archive)
            .args(&objects),
        "egcc-ar (archive)",
    );

    // 4. Link instructions: core archive, then the GNAT runtime (static
    //    works on OpenBSD: the runtime is -fPIE).
    println!("cargo:rustc-link-search=native={}", build.display());
    println!("cargo:rustc-link-lib=static=sparkcore");
    let adalib = find_adalib();
    println!("cargo:rustc-link-search=native={}", adalib.display());
    println!("cargo:rustc-link-lib=static=gnat");

    println!("cargo:rerun-if-changed={}", adasrc.display());
}
