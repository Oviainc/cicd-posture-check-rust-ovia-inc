// CLI integration tests for the Rust port, running the built binary
// against the samples shipped with the original Python checker.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_cicd-posture-check")
}

fn sample(name: &str) -> String {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("samples");
    path.push(name);
    path.to_string_lossy().into_owned()
}

fn run(args: &[&str]) -> (i32, String) {
    let output = Command::new(bin())
        .args(args)
        .output()
        .expect("binary runs");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn hardened_sample_exits_zero_with_holding_verdict() {
    let (code, out) = run(&["--inventory", &sample("hardened-org.json")]);
    assert_eq!(code, 0);
    assert!(out.contains("Score: 8 of 8 checks passed."));
    assert!(out.contains("POSTURE HOLDS ON SUPPLIED INVENTORY"));
    assert!(out.contains("active session"));
}

#[test]
fn weak_sample_exits_one_with_findings_verdict() {
    let (code, out) = run(&["--inventory", &sample("weak-posture-org.json")]);
    assert_eq!(code, 1);
    assert!(out.contains("Score: 0 of 8 checks passed."));
    assert!(out.contains("Overall: FINDINGS TO CLOSE"));
}

#[test]
fn positional_path_accepted() {
    let (code, _) = run(&[&sample("hardened-org.json")]);
    assert_eq!(code, 0);
}

#[test]
fn json_output_carries_tool_score_and_verdict() {
    let (code, out) = run(&[
        "--inventory",
        &sample("weak-posture-org.json"),
        "--json",
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("\"tool\": \"cicd_posture_check\""));
    assert!(out.contains("\"verdict\": \"FINDINGS TO CLOSE\""));
    assert!(out.contains("\"passed\": 0"));
}

#[test]
fn no_inventory_exits_two() {
    let (code, _) = run(&[]);
    assert_eq!(code, 2);
}

#[test]
fn missing_file_exits_two() {
    let (code, _) = run(&["--inventory", "/nonexistent/nope.json"]);
    assert_eq!(code, 2);
}

#[test]
fn malformed_and_non_object_json_exit_two() {
    let dir = std::env::temp_dir();
    let bad = dir.join("cicd-rust-bad.json");
    std::fs::write(&bad, "{not json").expect("write bad");
    let (code, _) = run(&["--inventory", bad.to_str().unwrap()]);
    assert_eq!(code, 2);
    let list = dir.join("cicd-rust-list.json");
    std::fs::write(&list, "[1, 2, 3]").expect("write list");
    let (code, _) = run(&["--inventory", list.to_str().unwrap()]);
    assert_eq!(code, 2);
}
