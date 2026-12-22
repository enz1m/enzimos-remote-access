// SPDX-License-Identifier: MIT
//! Tests of the unattended desktop-sharing record.
use enzimos_remote_access::{
    desktop_unattended,
    network,
};
use serde_json::{Value, json};

fn configuration() -> Value {
    json!({"schema":1,"enabled":true,"mode":"session-sharing","listen_address":"192.0.2.4","port":5900,"allowed_networks":["192.0.2.0/24"],"view_only":true,"max_fps":15,"output":null})
}
fn reviewed_network() -> Value {
    json!([network::identity(
        "192.0.2.4".parse().expect("test fixture"),
        "enp1s0",
        Some("home"),
        Some("0f8e4c1a-7b1d-4a8e-9f00-3b5a2c6d7e81"),
    )])
}
fn record(uid: u32) -> Value {
    desktop_unattended::record(uid, &configuration(), &reviewed_network()).expect("test fixture")
}
#[test]
fn records_hold_only_encrypted_vnc_sharing_on_an_identified_reviewed_network() {
    desktop_unattended::validate(&record(1000), 1000).unwrap();
    assert!(desktop_unattended::validate(&record(1000), 1001).is_err());
    for (pointer, replacement) in [
        ("/schema", json!(2)),
        ("/uid", json!(999)),
        ("/configuration/enabled", json!(false)),
        ("/configuration/mode", json!("remote-login")),
        ("/configuration/listen_address", json!("192.0.2.5")),
        ("/configuration/allowed_networks", json!(["0.0.0.0/0"])),
        ("/configuration/port", json!(80)),
        ("/network/0/connection", json!(null)),
        ("/network/0/zone", json!("")),
        ("/network/0/address", json!("192.0.2.5")),
        ("/network", json!([])),
    ] {
        let mut bad = record(1000);
        *bad.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            desktop_unattended::validate(&bad, 1000).is_err(),
            "{pointer}"
        );
    }
    // Sharing reviewed while firewalld was stopped has no zone to record.
    let mut unfiltered = record(1000);
    unfiltered["network"][0]["zone"] = json!(null);
    desktop_unattended::validate(&unfiltered, 1000).unwrap();
    let mut extra = record(1000);
    extra["password"] = json!("secret");
    assert!(desktop_unattended::validate(&extra, 1000).is_err());
    let mut rdp = configuration();
    rdp["schema"] = json!(2);
    assert!(desktop_unattended::record(1000, &rdp, &reviewed_network()).is_err());
    assert_eq!(
        desktop_unattended::reviewed(&record(1000))["connection"],
        "0f8e4c1a-7b1d-4a8e-9f00-3b5a2c6d7e81"
    );
}
