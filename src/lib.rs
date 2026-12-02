//! omnid — transactional unified control plane for OpenBSD.
//!
//! v0.1 spike scope: the transaction core + pf adapter.
//! Everything else (interfaces, rdomains, static routes, bgpd, iked,
//! privsep split, kqueue artifact watcher, gNMI northbound) is later work;
//! see DESIGN.md.

pub mod adapters;
pub mod crypto;
pub mod diff;
pub mod event;
pub mod model;
pub mod ops;
pub mod pf;
pub mod privsep;
pub mod proto;
pub mod store;
pub mod sys;
pub mod txn;
pub mod watcher;

// The proved SPARK core bridge (feature `spark-core`): redaction and
// rollback bounds run inside the GNATprove-proved Ada core via the C
// ABI. Proof state: spark-core/README.md. OFF by default.
#[cfg(feature = "spark-core")]
pub mod spark_glue;
