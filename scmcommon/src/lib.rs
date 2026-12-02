// =============================================================================
// scmcommon — code shared by the OpenSCM agent (scmclient) and scmproxy
//
// Everything a program needs to talk the agent protocol to an OpenSCM server:
// the message types, Ed25519 signing, send times and nonces, the per-server
// identity on disk, and how far a server reply may be trusted.
// docs/design/0.11.0-agent-protocol.md, docs/design/1.2.0-scmproxy.md (R7).
// =============================================================================
pub mod crypto;
pub mod identity;
pub mod protocol;
pub mod trust;
