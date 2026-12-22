// SPDX-License-Identifier: MIT
//! Tests of the reviewed network identity and its approval sidecar.
use enzimos_platform::{files, json};
use enzimos_remote_access::{
    network,
    state::State,
};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, path::Path};

const HOME: &str = "5f0c8b1e-2d3a-4c5b-9e6f-7a8b9c0d1e2f";

fn approved_network() -> Value {
    json!([network::identity(
        "192.168.10.5".parse().expect("test fixture"),
        "wlan0",
        Some("home"),
        Some(HOME)
    )])
}
fn configuration() -> Value {
    json!({"enabled":true,"autostart":true,"listen_address":"192.168.10.5"})
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn write_record(directory: &Path, record: &Value) {
    files::atomic(
        &directory.join("approval.json"),
        &json::canonical(record).expect("test fixture"),
        0o600,
        // SAFETY: geteuid has no preconditions and cannot fail.
        Some(unsafe { libc::geteuid() }),
        true,
    )
    .expect("test fixture");
}

#[test]
fn a_different_interface_zone_or_connection_is_not_the_approved_network() {
    let approved = approved_network();
    network::require_identity(&approved, &approved_network()).unwrap();
    let address = "192.168.10.5".parse().unwrap();
    for observed in [
        network::identity(address, "enp1s0", Some("home"), Some(HOME)),
        network::identity(address, "wlan0", Some("public"), Some(HOME)),
        network::identity(
            address,
            "wlan0",
            Some("home"),
            Some("0b6d2f3e-1111-4c5b-9e6f-7a8b9c0d1e2f"),
        ),
        network::identity(address, "wlan0", Some("home"), None),
    ] {
        assert_eq!(
            network::require_identity(&approved, &json!([observed]))
                .unwrap_err()
                .0,
            "ssh-approved-network-changed"
        );
    }
}

#[test]
fn without_firewalld_the_reviewed_interface_and_connection_still_decide() {
    let approved = approved_network();
    let address = "192.168.10.5".parse().unwrap();
    network::require_identity(
        &approved,
        &json!([network::identity(address, "wlan0", None, Some(HOME))]),
    )
    .unwrap();
    for observed in [
        network::identity(address, "enp1s0", None, Some(HOME)),
        network::identity(address, "wlan0", None, None),
    ] {
        assert_eq!(
            network::require_identity(&approved, &json!([observed]))
                .unwrap_err()
                .0,
            "ssh-approved-network-changed"
        );
    }
}

#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn states() -> (tempfile::TempDir, std::path::PathBuf, State, State) {
    let work = std::path::PathBuf::from(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    );
    let temp = tempfile::Builder::new()
        .prefix("rust-ssh-state-fixture-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(work)
        .expect("test fixture");
    // SAFETY: geteuid has no preconditions and cannot fail.
    let owner = unsafe { libc::geteuid() };
    let directory = temp.path().join("ssh");
    let approving = State::new(&directory, owner, "approval-boot".into()).expect("test fixture");
    let later = State::new(&directory, owner, "later-boot".into()).expect("test fixture");
    (temp, directory, approving, later)
}
fn legacy() -> Value {
    json!({"schema":1,"uid":1000,"phase":"complete","boot_id":"approval-boot","configuration":configuration(),"detail":""})
}

#[test]
fn a_network_that_does_not_describe_the_listen_addresses_refuses() {
    let (_temp, directory, approving, later) = states();
    let misplaced = json!([network::identity(
        "192.168.10.6".parse().unwrap(),
        "wlan0",
        Some("home"),
        Some(HOME)
    )]);
    assert!(
        approving
            .write(1000, "complete", &configuration(), &misplaced, "")
            .is_err()
    );
    let mut record = legacy();
    record["schema"] = json!(2);
    record["network"] = misplaced.clone();
    write_record(&directory, &record);
    assert!(later.load().is_err());

    approving
        .write(1000, "complete", &configuration(), &approved_network(), "")
        .unwrap();
    let mut sidecar: Value =
        serde_json::from_slice(&std::fs::read(directory.join("approval-network.json")).unwrap())
            .unwrap();
    sidecar["network"] = misplaced;
    files::atomic(
        &directory.join("approval-network.json"),
        &json::canonical(&sidecar).unwrap(),
        0o600,
        None,
        true,
    )
    .unwrap();
    assert!(later.load().is_err());
}
