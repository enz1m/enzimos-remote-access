// SPDX-License-Identifier: MIT
//! Tests of the remote-access rdp handling.
use enzimos_remote_access::desktop_rdp;
use std::{
    io::Read,
    os::fd::{AsFd, AsRawFd},
    os::unix::fs::MetadataExt,
};
#[test]
#[allow(
    unsafe_code,
    reason = "Linux syscall ABI (fcntl, ftruncate, getuid, pread and others)."
)]
fn anonymous_credential_is_sealed_private_and_closed_by_ownership() {
    let password = "A".repeat(43);
    let fd = desktop_rdp::credential(&password).unwrap();
    let raw = fd.as_raw_fd();
    let mut reader = std::fs::File::from(fd.as_fd().try_clone_to_owned().unwrap());
    let meta = reader.metadata().unwrap();
    assert_eq!(meta.nlink(), 0);
    assert_eq!(meta.mode() & 0o7777, 0o600);
    // SAFETY: getuid has no preconditions and cannot fail.
    assert_eq!(meta.uid(), unsafe { libc::getuid() });
    assert_eq!(
        // SAFETY: F_GET_SEALS takes no pointers and `fd` keeps `raw` open.
        unsafe { libc::fcntl(raw, libc::F_GET_SEALS) },
        desktop_rdp::SEALS
    );
    assert_ne!(
        // SAFETY: F_GETFD takes no pointers and `fd` keeps `raw` open.
        unsafe { libc::fcntl(raw, libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    let mut bytes = vec![0; 43];
    assert_eq!(
        // SAFETY: The buffer pointer and length describe `bytes`, and `fd` keeps `raw` open.
        unsafe { libc::pread(raw, bytes.as_mut_ptr().cast(), bytes.len(), 0) },
        43
    );
    assert_eq!(bytes, password.as_bytes());
    // SAFETY: The buffer is a 1-byte literal and `fd` keeps `raw` open.
    assert_eq!(unsafe { libc::pwrite(raw, b"B".as_ptr().cast(), 1, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    // SAFETY: ftruncate takes no pointers and `fd` keeps `raw` open.
    assert_eq!(unsafe { libc::ftruncate(raw, 0) }, -1);
    // Receiver uses pread, so neither party depends on the shared write offset.
    let mut remaining = Vec::new();
    reader.read_to_end(&mut remaining).unwrap();
    assert!(remaining.is_empty());
    drop(fd);
    // SAFETY: F_GETFD takes no pointers; it only probes a closed descriptor number.
    assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
    for bad in [
        "short".to_owned(),
        "A".repeat(129),
        format!("{}\n", "A".repeat(32)),
    ] {
        assert!(desktop_rdp::credential(&bad).is_err());
    }
}
