pub mod config;
pub mod logs;
pub mod probe;
pub mod proxy;
pub mod tunnel;

#[cfg(unix)]
pub mod tun;

#[cfg(feature = "android")]
pub mod android;

pub use config::{
    build_uri_from_input, parse_resolver_addr, parse_uri_summary, BuildUriInput, ClientConfig,
    ResolvedProfile, UriSummary, DEFAULT_RESOLVERS,
};
pub use logs::{LogBuffer, LogEntry, LogLevel};
pub use probe::{probe_resolvers, ResolverProbeResult};
pub use tunnel::{EngineState, ProtectSocketFn, TelemetrySnapshot, TunnelClient, TunnelHandle};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
