// SPDX-License-Identifier: MIT
//! Tests of the remote-access service handling.
use enzimos_remote_access::service;
use zbus::{Message, message::Flags};
fn call(member: &str, has_body: bool) -> Message {
    let builder = Message::method_call(service::PATH, member)
        .expect("test fixture")
        .interface(service::NAME)
        .expect("test fixture")
        .sender(":1.27")
        .expect("test fixture");
    if has_body {
        builder.build(&"{\"schema\":1}").expect("test fixture")
    } else {
        builder.build(&()).expect("test fixture")
    }
}
#[test]
fn service_wire_rejects_wrong_path_signature_sender_and_no_reply_before_dispatch() {
    for (member, body) in [
        ("GetCapabilities", false),
        ("Query", false),
        ("Review", true),
        ("Apply", true),
        ("ReviewDisconnect", true),
        ("Disconnect", true),
        ("QueryDesktop", false),
        ("ReviewDesktop", true),
        ("ApplyDesktop", true),
        ("ReviewStopDesktop", true),
        ("StopDesktop", true),
        ("ReviewDesktopUnattended", true),
        ("SetDesktopUnattended", true),
    ] {
        let parsed = service::validate(&call(member, body)).unwrap();
        assert_eq!(parsed.member, member);
        assert_eq!(parsed.sender, ":1.27");
        assert_eq!(parsed.body.is_some(), body);
        assert!(service::validate(&call(member, !body)).is_err());
    }
    assert!(service::validate(&call("Introspect", false)).is_err());
    for (path, interface, sender) in [
        ("/bad", service::NAME, ":1.27"),
        (service::PATH, "dev.enzim.Other1", ":1.27"),
        (service::PATH, service::NAME, ":abc.def"),
    ] {
        let message = Message::method_call(path, "Apply")
            .unwrap()
            .interface(interface)
            .unwrap()
            .sender(sender)
            .unwrap()
            .build(&"{}")
            .unwrap();
        assert!(service::validate(&message).is_err());
    }
    let message = Message::method_call(service::PATH, "Apply")
        .unwrap()
        .interface(service::NAME)
        .unwrap()
        .sender(":1.27")
        .unwrap()
        .with_flags(Flags::NoReplyExpected)
        .unwrap()
        .build(&"{}")
        .unwrap();
    assert!(service::validate(&message).is_err());
    let capabilities = service::capabilities();
    assert_eq!(capabilities["rdp"], false);
    assert_eq!(capabilities["remote_login"], false);
    assert_eq!(capabilities["default_enabled"], false);
}
