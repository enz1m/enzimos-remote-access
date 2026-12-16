// SPDX-License-Identifier: MIT
//! `dev.enzim.Mesh1`: connects this computer to a private network provider.
//!
//! Installing and removing a provider stays with System1's reviewed `mesh-provider-change`.
//! This service signs the installed provider in and out, reports its state and keeps Phone
//! Link reachable over the tunnel. A connection is machine-wide, so every change needs the
//! `dev.enzim.mesh.connect` administrator authorization; any active local session may read
//! the state.
use crate::mesh_provider::{self as provider, Method, Provider, Request};
use enzimos_platform::{Error, Result, json, require};
use enzimos_system_backend::authority::Authority;
use futures_util::StreamExt;
use serde_json::{Value, json as value};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    task::JoinSet,
    time::{Instant, timeout},
};
use zbus::{
    AsyncDrop, Connection, Message, MessageStream,
    fdo::{RequestNameFlags, RequestNameReply},
    message::{Flags, Type},
};

/// Well-known bus name.
pub const NAME: &str = "dev.enzim.Mesh1";
/// Object path.
pub const PATH: &str = "/dev/enzim/Mesh1";
/// Authorization for every change.
pub const ACTION: &str = "dev.enzim.mesh.connect";
const MAX_REQUEST: usize = 2048;
const APPROVAL_MS: u64 = 120_000;
/// Method name and D-Bus signature of its arguments.
const METHODS: [(&str, &str); 7] = [
    ("Query", ""),
    ("Connect", "s"),
    ("ConnectWithKey", "sh"),
    ("Disconnect", "s"),
    ("Logout", "s"),
    ("PrepareRemoval", "s"),
    ("SetPhoneLink", "s"),
];

/// One admitted method call.
pub struct Call {
    /// Method name.
    pub member: &'static str,
    /// Unique bus name of the caller.
    pub sender: String,
    /// JSON request body.
    pub body: String,
    /// A sealed memfd holding a key, for `ConnectWithKey`.
    pub secret: Option<std::fs::File>,
}

/// Admit a method call by path, interface, member, signature and sender.
///
/// # Errors
///
/// Fails for unknown methods, wrong signatures, no-reply calls, non-unique senders or
/// oversized bodies.
pub fn validate(message: &Message) -> Result<Call> {
    let header = message.header();
    require(
        header.primary().msg_type() == Type::MethodCall
            && header.path().map(zbus::zvariant::ObjectPath::as_str) == Some(PATH)
            && header.interface().map(zbus::names::InterfaceName::as_str) == Some(NAME)
            && !header.primary().flags().contains(Flags::NoReplyExpected),
        "wire-method-or-signature-unavailable",
    )?;
    let (member, signature) = METHODS
        .iter()
        .find(|(name, _)| header.member().map(zbus::names::MemberName::as_str) == Some(*name))
        .ok_or_else(|| Error("wire-method-or-signature-unavailable".into()))?;
    let sender = header
        .sender()
        .map(zbus::names::UniqueName::as_str)
        .ok_or_else(|| Error("unique-system-bus-sender-required".into()))?;
    require(
        sender.starts_with(':') && sender.len() <= 255,
        "unique-system-bus-sender-required",
    )?;
    // A body of several values is a structure: zbus writes its signature in parentheses.
    let actual = message.body().signature().to_string();
    require(
        actual == *signature || actual == format!("({signature})"),
        "wire-method-or-signature-unavailable",
    )?;
    let unavailable = |_| Error("wire-method-or-signature-unavailable".into());
    let (body, secret) = match *signature {
        "" => {
            message.body().deserialize::<()>().map_err(unavailable)?;
            (String::new(), None)
        }
        "s" => (
            message
                .body()
                .deserialize::<String>()
                .map_err(unavailable)?,
            None,
        ),
        _ => {
            let (body, fd): (String, zbus::zvariant::OwnedFd) =
                message.body().deserialize().map_err(unavailable)?;
            (
                body,
                Some(std::fs::File::from(std::os::fd::OwnedFd::from(fd))),
            )
        }
    };
    require(body.len() <= MAX_REQUEST, "request-bound")?;
    Ok(Call {
        member,
        sender: sender.into(),
        body,
        secret,
    })
}

fn optional_text<'a>(request: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match &request[key] {
        Value::Null => Ok(None),
        Value::String(s) if s.is_empty() => Ok(None),
        Value::String(s) => Ok(Some(s)),
        _ => Err(Error("mesh-request-invalid".into())),
    }
}

/// Decode a request naming one provider, with only `allowed` further fields.
///
/// # Errors
///
/// Refuses unknown fields, providers or malformed JSON.
pub fn decode(body: &str, allowed: &[&str]) -> Result<(Provider, Value)> {
    let request = json::decode(body.as_bytes(), MAX_REQUEST)?;
    let object = request
        .as_object()
        .ok_or_else(|| Error("mesh-request-invalid".into()))?;
    require(
        object
            .keys()
            .all(|key| key == "provider" || allowed.contains(&key.as_str())),
        "mesh-request-invalid",
    )?;
    let provider = request["provider"]
        .as_str()
        .and_then(Provider::from_id)
        .ok_or_else(|| Error("mesh-provider-unknown".into()))?;
    Ok((provider, request))
}

/// Validate a `Connect` or `ConnectWithKey` body.
///
/// # Errors
///
/// Refuses invalid servers and device names.
pub fn connection_request(body: &str, method: Method) -> Result<Request> {
    let (provider, request) = decode(body, &["server", "hostname"])?;
    Ok(Request {
        provider,
        method,
        server: optional_text(&request, "server")?
            .map(provider::server_url)
            .transpose()?,
        hostname: optional_text(&request, "hostname")?
            .map(provider::hostname)
            .transpose()?,
    })
}

/// The service state shared by calls.
pub struct Api {
    authority: Authority,
    // One change at a time: provider clients and firewalld are not reentrant.
    change: Mutex<()>,
}

impl Api {
    /// Open the handler on `connection`.
    ///
    /// # Errors
    ///
    /// Fails when polkit or logind cannot be reached.
    pub async fn new(connection: Connection) -> Result<Self> {
        Ok(Self {
            authority: Authority::new(connection).await?,
            change: Mutex::new(()),
        })
    }

    async fn reader(&self, sender: &str) -> Result<()> {
        let peer = self.authority.peer(sender).await?;
        require(
            matches!(peer.kind.as_str(), "wayland" | "x11"),
            "active-local-graphical-session-required",
        )
    }

    async fn authorize(&self, sender: &str, arrived: Instant) -> Result<()> {
        self.authority
            .authorize(sender, ACTION, true, arrived.into_std(), APPROVAL_MS)
            .await
            .map(drop)
    }

    async fn blocking<T: Send + 'static>(
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        tokio::task::spawn_blocking(work)
            .await
            .map_err(|_| Error("mesh-provider-unavailable".into()))?
    }

    /// Handle one admitted call.
    ///
    /// # Errors
    ///
    /// Returns the refusal of validation, authorization or the provider.
    pub async fn handle(&self, call: Call) -> Result<Value> {
        let arrived = Instant::now();
        if call.member == "Query" {
            self.reader(&call.sender).await?;
            return Self::blocking(query).await;
        }
        let secret = call.secret;
        let body = call.body;
        let work: Box<dyn FnOnce() -> Result<Value> + Send> = match call.member {
            "Connect" => {
                let request = connection_request(&body, Method::Browser)?;
                Box::new(move || provider::connect(&request, None))
            }
            "ConnectWithKey" => {
                let request = connection_request(&body, Method::Key)?;
                let uid = self.authority.peer(&call.sender).await?.uid;
                let file = secret.ok_or_else(|| Error("mesh-key-invalid".into()))?;
                let raw = zeroize::Zeroizing::new(
                    enzimos_platform::memfile::read_sealed(&file, 4096, uid)
                        .map_err(|_| Error("mesh-key-invalid".into()))?,
                );
                let key = zeroize::Zeroizing::new(provider::key(&raw)?);
                Box::new(move || provider::connect(&request, Some(&key)))
            }
            "Disconnect" => {
                let (provider, _) = decode(&body, &[])?;
                Box::new(move || provider::disconnect(provider).map(|()| value!({})))
            }
            "Logout" => {
                let (provider, _) = decode(&body, &[])?;
                Box::new(move || provider::logout(provider).map(|()| value!({})))
            }
            "PrepareRemoval" => {
                let (provider, _) = decode(&body, &[])?;
                Box::new(move || {
                    provider::prepare_removal(provider)?;
                    if !Provider::ALL
                        .into_iter()
                        .any(|other| other != provider && other.installed())
                    {
                        // The last provider leaves the zone as installed.
                        provider::set_phone_link(true)?;
                    }
                    Ok(value!({}))
                })
            }
            "SetPhoneLink" => {
                let request = json::decode(body.as_bytes(), MAX_REQUEST)?;
                json::fields(&request, "on").map_err(|_| Error("mesh-request-invalid".into()))?;
                let on = request["on"]
                    .as_bool()
                    .ok_or_else(|| Error("mesh-request-invalid".into()))?;
                Box::new(move || provider::set_phone_link(on).map(|()| value!({})))
            }
            _ => return Err(Error("wire-method-or-signature-unavailable".into())),
        };
        let _change = self
            .change
            .try_lock()
            .map_err(|_| Error("mesh-busy".into()))?;
        self.authorize(&call.sender, arrived).await?;
        Self::blocking(work).await
    }
}

/// The state of every provider.
///
/// # Errors
///
/// Fails when the firewall cannot be read.
pub fn query() -> Result<Value> {
    let phone_link = provider::phone_link().unwrap_or(false);
    let rows = Provider::ALL
        .into_iter()
        .map(|p| {
            if !p.installed() {
                return provider::row(p, None, phone_link);
            }
            match provider::status(p) {
                Ok(status) => provider::row(p, Some(&status), phone_link),
                Err(error) => {
                    value!({"id":p.id(),"installed":true,"state":"unavailable","error":error.0})
                }
            }
        })
        .collect::<Vec<_>>();
    Ok(value!({"schema":1,"providers":rows,"phone_link":phone_link}))
}

fn public(error: &Error) -> String {
    let s = &error.0;
    if (1..=96).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        s.clone()
    } else {
        "operation-unavailable-or-outcome-unknown".into()
    }
}

async fn reply(connection: &Connection, message: &Message, result: Result<Value>) -> Result<()> {
    match result {
        Ok(value) => {
            let body = String::from_utf8(json::canonical(&value)?)
                .map_err(|_| Error("mesh-reply-encoding".into()))?;
            crate::bus_adapter::bounded(connection.reply(&message.header(), &body), 2).await
        }
        Err(error) => {
            let code = public(&error);
            let member = message
                .header()
                .member()
                .map(|m| m.to_string())
                .unwrap_or_default();
            eprintln!("{NAME}.{member} refused: {code}");
            crate::bus_adapter::bounded(
                connection.reply_error(&message.header(), "dev.enzim.Mesh1.Refused", &code),
                2,
            )
            .await
        }
    }
}

/// Whether a successful call of `member` announces `Changed`. A `Query` does not, so a
/// client that re-queries on `Changed` does not loop.
fn changes_state(member: &str) -> bool {
    member != "Query"
}

/// Serve calls until idle for `idle`.
///
/// # Errors
///
/// Fails when the bus name cannot be held or the bus disconnects.
pub async fn serve(mut stream: MessageStream, api: Api, idle: Duration) -> Result<()> {
    let connection = Connection::from(&stream);
    let ownership = crate::bus_adapter::bounded(
        connection.request_name_with_flags(NAME, RequestNameFlags::DoNotQueue.into()),
        2,
    )
    .await?;
    require(
        ownership == RequestNameReply::PrimaryOwner,
        "mesh-service-name-unavailable",
    )?;
    let api = Arc::new(api);
    let mut tasks = JoinSet::new();
    let mut last = Instant::now();
    loop {
        tokio::select! {
            message = stream.next() => {
                let message = message
                    .ok_or_else(|| Error("mesh-service-bus-disconnected".into()))?
                    .map_err(|_| Error("mesh-service-bus-disconnected".into()))?;
                if message.header().primary().msg_type() != Type::MethodCall { continue; }
                let call = match validate(&message) {
                    Ok(call) if tasks.len() < 4 => call,
                    refused => {
                        let error = refused.err().unwrap_or_else(|| Error("mesh-request-bound".into()));
                        reply(&connection, &message, Err(error)).await?;
                        last = Instant::now();
                        continue;
                    }
                };
                let api = Arc::clone(&api);
                let connection = connection.clone();
                let changes = changes_state(call.member);
                tasks.spawn(async move {
                    let result = timeout(Duration::from_secs(240), api.handle(call))
                        .await
                        .unwrap_or_else(|_| Err(Error("mesh-request-outcome-unknown".into())));
                    let changed = changes && result.is_ok();
                    reply(&connection, &message, result).await?;
                    if changed {
                        let _ = crate::bus_adapter::bounded(
                            connection.emit_signal(None::<&str>, PATH, NAME, "Changed", &()),
                            2,
                        )
                        .await;
                    }
                    Ok::<_, Error>(())
                });
            },
            finished = tasks.join_next(), if !tasks.is_empty() => {
                finished
                    .ok_or_else(|| Error("mesh-request-outcome-unknown".into()))?
                    .map_err(|_| Error("mesh-request-outcome-unknown".into()))??;
                last = Instant::now();
            },
            () = tokio::time::sleep_until(last + idle), if tasks.is_empty() => break,
        }
    }
    crate::bus_adapter::bounded(connection.release_name(NAME), 2).await?;
    stream.async_drop().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_changes_announce_changed() {
        assert!(!changes_state("Query"));
        for (member, _) in METHODS.iter().filter(|(m, _)| *m != "Query") {
            assert!(changes_state(member), "{member}");
        }
    }

    #[test]
    fn requests_name_a_known_provider_and_no_other_fields() {
        let (provider, _) = decode(r#"{"provider":"netbird"}"#, &[]).unwrap();
        assert_eq!(provider, Provider::Netbird, "netbird");
        assert!(
            decode(r#"{"provider":"zerotier"}"#, &[]).is_err(),
            "unknown provider"
        );
        assert!(
            decode(r#"{"provider":"tailscale","key":"tskey-x"}"#, &["server"]).is_err(),
            "a key never travels in the JSON body"
        );
    }

    #[test]
    fn connection_requests_validate_server_and_name() {
        let request = connection_request(
            r#"{"provider":"tailscale","server":"https://hs.example.org/","hostname":"Laptop"}"#,
            Method::Key,
        )
        .unwrap();
        assert_eq!(request.server.as_deref(), Some("https://hs.example.org"));
        assert_eq!(request.hostname.as_deref(), Some("laptop"));
        assert!(
            connection_request(
                r#"{"provider":"tailscale","server":"http://example.org"}"#,
                Method::Browser
            )
            .is_err(),
            "public plain http"
        );
        let plain =
            connection_request(r#"{"provider":"netbird","server":""}"#, Method::Browser).unwrap();
        assert!(
            plain.server.is_none(),
            "empty means the provider's own server"
        );
    }

    #[test]
    fn a_key_call_carries_its_body_and_descriptor() {
        let file = tempfile::tempfile().unwrap();
        let message = Message::method_call(PATH, "ConnectWithKey")
            .unwrap()
            .interface(NAME)
            .unwrap()
            .sender(":1.42")
            .unwrap()
            .build(&(
                r#"{"provider":"tailscale"}"#,
                zbus::zvariant::Fd::from(&file),
            ))
            .unwrap();
        let call = validate(&message).unwrap();
        assert_eq!(call.member, "ConnectWithKey");
        assert!(call.secret.is_some(), "the descriptor arrives");
        let plain = Message::method_call(PATH, "Connect")
            .unwrap()
            .interface(NAME)
            .unwrap()
            .sender(":1.42")
            .unwrap()
            .build(&(r#"{"provider":"tailscale"}"#,))
            .unwrap();
        assert_eq!(validate(&plain).unwrap().member, "Connect");
    }

    #[test]
    fn refusals_on_the_wire_are_codes_only() {
        assert_eq!(
            public(&Error("mesh-key-refused".into())),
            "mesh-key-refused"
        );
        assert_eq!(
            public(&Error("tskey-auth-secret in a message".into())),
            "operation-unavailable-or-outcome-unknown"
        );
    }
}
