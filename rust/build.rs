use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/rekoav.ico");
    println!("cargo:rerun-if-changed=assets/rekoav.rc");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_obj = out_dir.join("rekoav_res.o");

    let status = Command::new("windres")
        .args([
            "-I",
            "assets",
            "-i",
            "assets/rekoav.rc",
            "-O",
            "coff",
            "-o",
            res_obj.to_str().unwrap(),
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bin=RekoAV={}", res_obj.display());
        }
        Ok(s) => {
            println!("cargo:warning=windres exited with {s}; executable icon skipped");
        }
        Err(e) => {
            println!("cargo:warning=windres not available ({e}); executable icon skipped");
        }
    }
}
