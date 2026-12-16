// SPDX-License-Identifier: MIT
//! Remote-access D-Bus service.
use enzimos_platform::{Error, Result};
#[allow(
    unsafe_code,
    reason = "Single-threaded startup sanitizes the process environment before launching workers."
)]
fn execute() -> Result<()> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let mesh = match arguments.as_slice() {
        [] => false,
        [argument] if argument == "mesh" => true,
        _ => return Err(Error("remote-service-arguments-unavailable".into())),
    };
    enzimos_remote_access::ssh_provider::root_context()?;
    std::env::set_current_dir("/")?;
    for (name, _) in std::env::vars_os() {
        // SAFETY: The process is still single-threaded here, so no other thread reads the
        // environment.
        unsafe { std::env::remove_var(name) };
    }
    for (name, value) in [
        ("PATH", "/usr/bin"),
        ("HOME", "/nonexistent"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
    ] {
        // SAFETY: The process is still single-threaded here, so no other thread reads the
        // environment.
        unsafe { std::env::set_var(name, value) };
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| Error("remote-service-runtime-unavailable".into()))?;
    runtime.block_on(async {
        let builder = zbus::connection::Builder::system()
            .map_err(|_| Error("remote-service-bus-unavailable".into()))?
            .max_queued(32);
        let connection = enzimos_remote_access::bus_adapter::bounded(builder.build(), 5).await?;
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::MethodCall)
            .build();
        let stream = enzimos_remote_access::bus_adapter::bounded(
            zbus::MessageStream::for_match_rule(rule, &connection, Some(32)),
            2,
        )
        .await?;
        if mesh {
            let api = enzimos_remote_access::mesh::Api::new(connection.clone()).await?;
            return enzimos_remote_access::mesh::serve(
                stream,
                api,
                std::time::Duration::from_secs(60),
            )
            .await;
        }
        let api = enzimos_remote_access::service::Api::new(connection.clone()).await?;
        enzimos_remote_access::service::serve(stream, api, std::time::Duration::from_secs(60)).await
    })
}
fn main() {
    if let Err(error) = execute() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
