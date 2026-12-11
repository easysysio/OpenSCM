// =============================================================================
// scmproxy — the OpenSCM proxy, as a library (the binary is src/main.rs)
//
// 1.2.0 builds it in steps (docs/design/1.2.0-scmproxy.md, §7): first it
// enrolls and checks in with the server like an agent; then it listens for
// the agents of its network zone and relays their traffic. From 1.2.1 it can
// be upgraded from the server (upgrade.rs, R8).
// =============================================================================
pub mod checkin;
pub mod config;
pub mod relay;
pub mod tls;
pub mod upgrade;
