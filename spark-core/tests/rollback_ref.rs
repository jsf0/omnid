// rollback_ref.rs — reference oracle for the SPARK Omnid.History port.
// This is the VERBATIM bounds logic of the FIXED Rust code,
// src/txn.rs:457-460 (the v1.0.1 wraparound fix): compare in u64
// BEFORE any narrowing cast.
//
//   if n >= hist.len() as u64 { reject }
//   target_idx = hist.len() - 1 - n as usize

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let len: usize = args[1].parse().unwrap();
    let n: u64 = args[2].parse().unwrap();
    if n >= len as u64 {
        println!("REJECT");
    } else {
        println!("OK {}", len - 1 - n as usize);
    }
}
