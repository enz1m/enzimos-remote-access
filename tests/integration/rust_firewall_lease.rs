// SPDX-License-Identifier: MIT
//! Tests of the firewall lease kept across firewalld restarts.
use enzimos_platform::{Error, Result};
use enzimos_remote_access::{
    firewall::{Interface, Rule},
    firewall_journal::Journal,
    firewall_lease::{Restored, restore},
};
use std::{collections::BTreeSet, os::unix::fs::PermissionsExt, path::Path};
#[derive(Default)]
struct Firewalld {
    rows: BTreeSet<String>,
    stopped: bool,
}
impl Interface for Firewalld {
    fn query(&mut self, r: &Rule) -> Result<bool> {
        assert!(!self.stopped, "a stopped firewalld was queried");
        Ok(self.rows.contains(&r.rule))
    }
    fn add(&mut self, r: &Rule) -> Result<String> {
        assert!(!self.stopped, "a stopped firewalld was changed");
        self.rows.insert(r.rule.clone());
        Ok(r.zone.clone())
    }
    fn remove(&mut self, r: &Rule) -> Result<()> {
        assert!(!self.stopped, "a stopped firewalld was changed");
        self.rows.remove(&r.rule);
        Ok(())
    }
}
fn lease() -> Vec<Rule> {
    ["from approved network accept", "to the listener reject"]
        .map(|rule| Rule {
            zone: "policy:enzimosRemote".into(),
            rule: rule.into(),
        })
        .to_vec()
}
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn journal<'a>(path: &'a Path, firewalld: &'a mut Firewalld) -> Journal<'a, Firewalld> {
    Journal {
        path,
        // SAFETY: geteuid has no preconditions and cannot fail.
        owner: unsafe { libc::geteuid() },
        boot_id: "00000000-0000-0000-0000-000000000001",
        interface: firewalld,
    }
}
fn fixture() -> tempfile::TempDir {
    let work = std::path::PathBuf::from(
        std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    );
    tempfile::Builder::new()
        .prefix("rust-firewall-lease-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(work)
        .expect("test fixture")
}

fn present(journal: &Journal<'_, Firewalld>) -> BTreeSet<String> {
    journal.interface.rows.clone()
}
fn names(rules: &[Rule]) -> BTreeSet<String> {
    rules.iter().map(|r| r.rule.clone()).collect()
}

#[test]
fn a_firewalld_reload_restores_the_lease_once_the_approval_still_holds() {
    let temp = fixture();
    let path = temp.path().join("firewall.json");
    let mut firewalld = Firewalld::default();
    let rules = lease();
    let mut journal = journal(&path, &mut firewalld);
    journal.acquire(&rules).unwrap();

    let held = restore(&mut journal, &rules, true, || Ok(()));
    assert_eq!(held.unwrap(), Restored::Held);

    journal.interface.rows.clear();
    let mut checked = false;
    let restored = restore(&mut journal, &rules, true, || {
        checked = true;
        Ok(())
    });
    assert_eq!(restored.unwrap(), Restored::Reacquired);
    assert!(checked, "the approval was not checked before leasing again");
    assert_eq!(names(&journal.load().unwrap()), names(&rules));
    assert_eq!(present(&journal), names(&rules));
}

#[test]
fn an_intact_lease_on_a_changed_network_keeps_only_its_rejects() {
    let temp = fixture();
    let path = temp.path().join("firewall.json");
    let mut firewalld = Firewalld::default();
    let rules = lease();
    let rejects = names(&rules[1..]);
    let mut journal = journal(&path, &mut firewalld);
    journal.acquire(&rules).unwrap();
    for refusal in [
        "ssh-approved-network-changed",
        "listen-address-unavailable",
        "desktop-approved-network-changed",
    ] {
        let error = restore(&mut journal, &rules, true, || Err(Error(refusal.into())));
        assert_eq!(error.unwrap_err().0, refusal);
        assert_eq!(present(&journal), rejects);
        assert_eq!(names(&journal.load().unwrap()), rejects);
    }
    let restored = restore(&mut journal, &rules, true, || Ok(()));
    assert_eq!(restored.unwrap(), Restored::Reacquired);
    assert_eq!(present(&journal), names(&rules));
}

#[test]
fn borrowed_rules_stay_when_the_lease_narrows() {
    let temp = fixture();
    let path = temp.path().join("firewall.json");
    let mut firewalld = Firewalld::default();
    let rules = lease();
    firewalld.rows.insert(rules[0].rule.clone());
    let mut journal = journal(&path, &mut firewalld);
    journal.acquire(&rules).unwrap();
    let error = restore(&mut journal, &rules, true, || {
        Err(Error("ssh-approved-network-changed".into()))
    });
    assert!(error.is_err());
    assert_eq!(present(&journal), names(&rules));
    assert_eq!(names(&journal.load().unwrap()), names(&rules[1..]));
}
