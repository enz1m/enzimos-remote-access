// SPDX-License-Identifier: MIT
//! Tests of the remote-access native units handling.
use enzimos_remote_access::desktop_unit_trust;
const DESKTOP: &str = include_str!("../../packaging/enzimos-desktop-sharing@.service");
#[test]
fn native_availability_refuses_a_changed_template() {
    assert!(desktop_unit_trust::native_template(DESKTOP.as_bytes()));
    let changed = DESKTOP.replace("desktop-entry release %i", "desktop-entry prepare %i");
    assert_ne!(changed, DESKTOP);
    assert!(!desktop_unit_trust::native_template(changed.as_bytes()));
}
