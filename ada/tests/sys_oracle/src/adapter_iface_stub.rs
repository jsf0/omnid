//  adapter_iface_stub.rs — the RECORDING/fxiture stub of
//  crate::adapters::iface for the W4.5.3 route differential.
//  route.rs is mounted VERBATIM; its iface::state dependency (the
//  real adapters/iface.rs is W4.5.9) reads the HARNESS FIXTURES:
//  <root>/ifaces/<name>.txt with "addr <ip>" lines; a missing
//  file = the interface does not exist.  The Ada side's
//  H_Iface_State callback behaves identically.

pub struct IfaceState {
    pub addrs: Vec<(String, u8)>,
}

fn root() -> String {
    std::env::var("W4_ROUTE_ROOT").unwrap_or_default()
}

pub fn state(name: &str) -> Result<IfaceState, String> {
    let p = format!("{}/ifaces/{}.txt", root(), name);
    if !std::path::Path::new(&p).exists() {
        return Err(format!(
            "ifconfig {}: device not found",
            name
        ));
    }
    let text =
        std::fs::read_to_string(&p).unwrap_or_default();
    let mut addrs = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(a) = l.strip_prefix("addr ") {
            addrs.push((a.trim().to_string(), 0));
        }
    }
    Ok(IfaceState { addrs })
}
