#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]

//! Verification oracles:
//! - Porcupine-style [`crate::oracle::LinearizabilityOracle`] for concurrent histories (completed + in-flight ops).
//! - Bounded virtual-time [`crate::oracle::EventuallyOracle`] and [`crate::oracle::FairRecoveryLivenessOracle`].
//! - Elle / Adya transactional isolation oracle ([`crate::oracle::check_elle_isolation`]).

mod elle;
mod linearizability;
mod liveness;

pub use elle::*;
pub use linearizability::*;
pub use liveness::*;

#[cfg(test)]
mod tests;
