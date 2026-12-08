use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path, process::Command};

fn keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn summary_matches_full_totals_and_only_emits_the_public_schema() {
    let root = std::env::temp_dir().join(format!("fleetdu-summary-fixture-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fleetdu"))
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap()
    };
    let scan = |args: &[&str]| {
        let out = run(args);
        assert!(out.status.success(), "{:?}", out.stderr);
        if args.contains(&"--summary") {
            assert!(out.stderr.is_empty());
        }
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let category_root = root.join("private-root/target");
    fs::create_dir_all(category_root.join("node_modules")).unwrap();
    fs::write(category_root.join("CACHEDIR.TAG"), b"").unwrap();
    fs::write(
        category_root.join("node_modules/private-item.secret-ext"),
        vec![23; 32768],
    )
    .unwrap();
    let full = scan(&[
        "scan",
        "-j1",
        "private-root",
        "missing-root",
        "--host",
        "private-host",
        "--html",
        "full.html",
    ]);
    let summary = scan(&[
        "scan",
        "-j1",
        "--summary",
        "private-root",
        "missing-root",
        "--host",
        "private-host",
    ]);
    assert_eq!(
        keys(&summary),
        [
            "schema",
            "observed_at_ms",
            "allocated_bytes",
            "files",
            "directories",
            "errors",
            "categories"
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(summary["schema"], "fleetdu.storage-summary.v1");
    assert!(summary["observed_at_ms"].as_u64().unwrap() > 0);
    for (new, old) in [
        ("allocated_bytes", "total_bytes"),
        ("directories", "dirs"),
        ("files", "files"),
        ("errors", "errors"),
    ] {
        assert_eq!(summary[new], full[old]);
    }
    assert!(summary["errors"].as_u64().unwrap() > 0);
    assert_eq!(full["categories"][0]["name"], "Rust target");
    assert_eq!(
        summary["categories"],
        json!([{"kind":"rust_target","allocated_bytes":full["categories"][0]["bytes"],"directories":1}])
    );
    assert!(root.join("full.html").is_file());
    fs::create_dir(root.join("empty")).unwrap();
    let output = run(&["scan", "--summary", "-j1", "empty", "--out", "small.json"]);
    assert!(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty());
    let empty: Value = serde_json::from_slice(&fs::read(root.join("small.json")).unwrap()).unwrap();
    assert_eq!(
        (empty["allocated_bytes"].as_u64(), empty["errors"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(empty["categories"], json!([]));
    let rejected = run(&[
        "scan",
        "--summary",
        "private-root",
        "--host",
        "private-host",
        "--html",
        "private-report",
        "--out",
        "never.json",
    ]);
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&rejected.stderr).contains("private-"));
    for path in ["private-report", "never.json"] {
        assert!(!root.join(Path::new(path)).exists());
    }
    fs::remove_dir_all(root).unwrap();
}
