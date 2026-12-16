// SPDX-License-Identifier: MIT
//! SSH hosting and desktop sharing for enzimOS, with the service, client and unit entry points.
pub mod bus_adapter;
pub mod client;
pub mod compositor_grant;
/// Validation and rendering of remote-access configurations.
pub mod config;
pub mod connections;
pub mod controller;
pub mod desktop_binding;
pub mod desktop_credential;
pub mod desktop_dispatch;
pub mod desktop_events;
pub mod desktop_grant;
pub mod desktop_identity;
pub mod desktop_provider;
pub mod desktop_rdp;
pub mod desktop_rdp_observer;
pub mod desktop_session;
pub mod desktop_store;
pub mod desktop_unattended;
pub mod desktop_unit;
pub mod desktop_unit_trust;
pub mod desktop_viewers;
pub mod desktop_worker;
pub mod dispatch;
pub mod firewall;
pub mod firewall_bus;
pub mod firewall_journal;
pub mod firewall_lease;
/// SSH public key validation.
pub mod keys;
/// Desktop-sharing listener reservation and handoff.
pub mod listener;
pub mod mesh;
pub mod mesh_provider;
/// Local addresses, interfaces and the reviewed network identity.
pub mod network;
pub mod notify;
pub mod service;
pub mod session_guard;
pub mod slots;
pub mod sockets;
pub mod ssh_files;
pub mod ssh_provider;
/// Approval record of the SSH provider.
pub mod state;
pub mod system;
