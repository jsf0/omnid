//  watcher_txn_stub.rs — the RECORDING stub of crate::txn for the
//  W4.4 watcher differential.  The real src/txn.rs (1284 LOC) is
//  W4.5/W4.6 work; watcher.rs is mounted VERBATIM against this
//  stub (signatures matching its three call sites), and the Ada
//  side records the same lines from its callbacks.

use crate::event;
use crate::store::Store;
use std::time::{SystemTime, UNIX_EPOCH};

fn tms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

pub fn repair_if_drift(_s: &Store) -> bool {
    event::log_line(&format!("w.call=repair t={}", tms()));
    true
}

pub fn quarantine_canonical(_s: &Store) {
    event::log_line(&format!("w.call=quarantine t={}", tms()));
}

pub fn audit(_s: &Store, _fix: bool) {
    event::log_line(&format!("w.call=audit t={}", tms()));
}
