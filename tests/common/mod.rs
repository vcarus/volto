//! Shared test harness: a self-signed Volto instance, HTTP/3 clients and cooperating TCP targets.
//!
//! The HTTP/3 client, [`h3client`], is built on `volto::h3`; its module documentation says what
//! that costs.
//!
//! Helpers that assert are synchronous `#[track_caller]` functions returning a future, so a failure
//! names the test rather than the helper (D66). A public `*_at` variant takes the caller already
//! captured, for a test file's own asserting helper.

#![allow(dead_code)]
// Each integration test binary uses a subset of this.

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the
// scaffolding counts numbers these binaries chose themselves.
#![allow(clippy::as_conversions)]

pub mod attempts;
pub mod bauta;
mod exchange;
pub mod forwarder;
pub mod h3client;
pub mod huffman;
mod log;
mod probe;
pub mod rawstream;
mod server;
// Also loaded by `scripts.rs`, and `it_cli` and `it_reload` load both.
#[allow(clippy::duplicate_mod)]
#[path = "server_table.rs"]
mod server_table;
mod targets;
mod tls;
mod wait;

pub use h3client::{CONNECT_UDP, ClientStream, H3Client, Response};
// Reached as `common::x`, as they were before the split. Each binary uses a part of them, so a
// re-export some binary leaves unused is not a fault.
#[allow(unused_imports)]
pub use {exchange::*, log::*, probe::*, server::*, targets::*, tls::*, wait::*};

use std::net::SocketAddr;
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::{EchConfig, EchGreaseConfig, EchMode};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::hpke;
use rustls::pki_types::{CertificateDer, EchConfigListBytes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use volto::config::Config;
use volto::datagram;
use volto::h3api::{FieldValue, Method, Request, Status};
use volto::quic::ReloadHandle;
use volto::quic::{Server, Stopped};
use volto::quicapi;
use volto::shutdown::Trigger;

/// Upper bound for anything that should complete promptly on loopback.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Generous upper bound for a shutdown that should take about as long as its grace period. Failing
/// this means the grace period is not being enforced.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(20);
