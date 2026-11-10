//! Minimal, dependency-free crypto helpers for the WireGuard adapter.
//!
//! The wg adapter must verify that the private key in the committed
//! config matches the key loaded in the kernel — but `ifconfig wgX`
//! never displays the private key, only the DERIVED public key
//! (`wgpubkey`). So the daemon derives the public key itself and
//! compares against the kernel's answer. This module implements
//! X25519 (RFC 7748) with 51-bit limbs and a Montgomery ladder; a
//! successful commit where `verify()` passes is therefore also an
//! end-to-end test of this implementation against the wg(4) driver's
//! own derivation.
//!
//! Base64 encode/decode lives here too (standard alphabet) so the
//! daemon validates and normalizes WireGuard keys without pulling a
//! dependency — important because the OpenBSD build target must stay
//! buildable offline.

// ---------------------------------------------------------------------------
// X25519 over GF(2^255 - 19), 5 limbs of 51 bits (u128 accumulation)
// ---------------------------------------------------------------------------

type Fe = [u64; 5]; // little-endian limbs, radix 2^51

const M51: u64 = (1u64 << 51) - 1;

/// 2p expressed in limbs (used by fe_sub to stay positive):
/// (2^52-38) + (2^52-2) * (2^51 + 2^102 + 2^153 + 2^204) = 2^256 - 38.
const TWO_P: Fe = [
    (1u64 << 52) - 38,
    (1u64 << 52) - 2,
    (1u64 << 52) - 2,
    (1u64 << 52) - 2,
    (1u64 << 52) - 2,
];

/// a24 = (486662 - 2) / 4.
const A24: Fe = [121665, 0, 0, 0, 0];

fn fe_one() -> Fe {
    [1, 0, 0, 0, 0]
}

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut w = [0u64; 4];
    for i in 0..4 {
        let mut v = 0u64;
        for j in 0..8 {
            v |= (s[i * 8 + j] as u64) << (8 * j);
        }
        w[i] = v;
    }
    [
        w[0] & M51,
        (w[0] >> 51 | w[1] << 13) & M51,
        (w[1] >> 38 | w[2] << 26) & M51,
        (w[2] >> 25 | w[3] << 39) & M51,
        (w[3] >> 12) & M51, // bit 255 masked (RFC 7748 decode rule)
    ]
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    // Limbs stay < 2^53; fe_mul and the u128 fold tolerate that bound.
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + TWO_P[0] - b[0],
        a[1] + TWO_P[1] - b[1],
        a[2] + TWO_P[2] - b[2],
        a[3] + TWO_P[3] - b[3],
        a[4] + TWO_P[4] - b[4],
    ]
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // Full 5x5 schoolbook product in u128, then fold indices >= 5 by
    // 2^255 = 19 (mod p) and carry in u128 space so nothing can wrap.
    let mut t = [0u128; 9];
    for i in 0..5 {
        for j in 0..5 {
            t[i + j] += (a[i] as u128) * (b[j] as u128);
        }
    }
    let mut r: [u128; 5] = [t[0], t[1], t[2], t[3], t[4]];
    r[0] += 19 * t[5];
    r[1] += 19 * t[6];
    r[2] += 19 * t[7];
    r[3] += 19 * t[8];

    let mut out = [0u64; 5];
    let mut c: u128 = 0;
    for i in 0..5 {
        let v = r[i] + c;
        out[i] = (v & (M51 as u128)) as u64;
        c = v >> 51;
    }
    // c is tiny (bounded by the u128 arithmetic above); fold it back
    // in u128 space and run one last small carry chain. Limbs end
    // < 2^51 + eps, which every later consumer tolerates.
    let mut v0 = out[0] as u128 + c * 19;
    out[0] = (v0 & (M51 as u128)) as u64;
    v0 >>= 51;
    let mut vi = out[1] as u128 + v0;
    out[1] = (vi & (M51 as u128)) as u64;
    vi >>= 51;
    let mut v2 = out[2] as u128 + vi;
    out[2] = (v2 & (M51 as u128)) as u64;
    v2 >>= 51;
    let mut v3 = out[3] as u128 + v2;
    out[3] = (v3 & (M51 as u128)) as u64;
    v3 >>= 51;
    let v4 = out[4] as u128 + v3;
    out[4] = (v4 & (M51 as u128)) as u64;
    let extra = (v4 >> 51) as u64; // <= a few; may set the 2^255 bit
    if extra > 0 {
        // 2^255 == 19 (mod p): fold instead of dropping.
        out[0] = out[0].wrapping_add(extra.wrapping_mul(19));
        let mut carry = out[0] >> 51;
        out[0] &= M51;
        for i in 1..5 {
            let nv = out[i] + carry;
            out[i] = nv & M51;
            carry = nv >> 51;
        }
        // carry out of limb 4 is at most 1 -> fold once more.
        if carry > 0 {
            out[0] = out[0].wrapping_add(carry.wrapping_mul(19));
            let c2 = out[0] >> 51;
            out[0] &= M51;
            out[1] += c2;
        }
    }
    out
}

fn fe_invert(z: &Fe) -> Fe {
    // z^(p-2), p = 2^255 - 19, p-2 = 0x7fff...eb (bit 254 down to 0).
    let mut result = fe_one();
    for t in (0..255).rev() {
        result = fe_mul(&result, &result);
        // bit t of p-2: top byte 0x7f, middle 0xff, low byte 0xeb
        let byte = if t >= 248 {
            0x7f
        } else if t < 8 {
            0xeb
        } else {
            0xff
        };
        if (byte >> (t % 8)) & 1 == 1 {
            result = fe_mul(&result, z);
        }
    }
    result
}

fn fe_to_bytes(f: &Fe) -> [u8; 32] {
    let mut t = *f;
    // Full carry so limbs 0..3 are < 2^51 (limb 4 may be a hair over).
    let mut carry = t[0] >> 51;
    t[0] &= M51;
    for i in 1..5 {
        let v = t[i] + carry;
        t[i] = v & M51;
        carry = v >> 51;
    }
    // t[4] can still hold the 2^255 bit: fold it (2^255 == 19).
    if carry > 0 {
        t[0] = t[0].wrapping_add(19 * carry);
        let c = t[0] >> 51;
        t[0] &= M51;
        t[1] += c;
    }
    // Conditional subtract p (ref10 pack trick): q == 1 iff t >= p.
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;
    let mut c = t[0] >> 51;
    t[0] &= M51;
    for i in 1..5 {
        let v = t[i] + c;
        t[i] = v & M51;
        c = v >> 51;
    }
    t[4] &= M51; // the dropped bit is 2^255, already folded via q

    // Assemble 256 bits, then split into bytes little-endian.
    let w = [
        t[0] | t[1] << 51,
        t[1] >> 13 | t[2] << 38,
        t[2] >> 26 | t[3] << 25,
        t[3] >> 39 | t[4] << 12,
    ];
    let mut out = [0u8; 32];
    for i in 0..4 {
        for j in 0..8 {
            out[i * 8 + j] = (w[i] >> (8 * j)) as u8;
        }
    }
    out
}

fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    // Branchless-ish conditional swap (values are not secret in this
    // threat model — the daemon is not keying a handshake on the hot
    // path — but constant-shape code is free here).
    let mask = 0u64.wrapping_sub(swap & 1); // 0 or !0
    for i in 0..5 {
        let d = (a[i] ^ b[i]) & mask;
        a[i] ^= d;
        b[i] ^= d;
    }
}

/// RFC 7748 X25519: scalar * u, both as 32-byte little-endian strings.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let mut ub = *u;
    ub[31] &= 127;
    let x1 = fe_from_bytes(&ub);
    let mut x2 = fe_one();
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3 = fe_one();
    let mut swap: u64 = 0;
    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= kt;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = fe_add(&x2, &z2);
        let aa = fe_mul(&a, &a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_mul(&b, &b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let dacb_add = fe_add(&da, &cb);
        x3 = fe_mul(&dacb_add, &dacb_add);
        let dacb_sub = fe_sub(&da, &cb);
        let sq = fe_mul(&dacb_sub, &dacb_sub);
        z3 = fe_mul(&x1, &sq);
        x2 = fe_mul(&aa, &bb);
        let t2 = fe_add(&aa, &fe_mul(&e, &A24));
        z2 = fe_mul(&e, &t2);
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);
    let zi = fe_invert(&z2);
    fe_to_bytes(&fe_mul(&x2, &zi))
}

/// WireGuard public key = X25519(private, base point u=9).
pub fn x25519_public_key(private: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private, &base)
}

// ---------------------------------------------------------------------------
// base64 (standard alphabet, with padding)
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32 + 26),
        b'0'..=b'9' => Some((c - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict decoder: rejects bad lengths, whitespace, and embedded pads.
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let pads = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if pads > 2 {
        return None;
    }
    if bytes[..bytes.len() - pads].iter().any(|&c| c == b'=') {
        return None; // pad only at the end
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let v2 = if chunk[2] == b'=' { 0 } else { b64_val(chunk[2])? };
        let v3 = if chunk[3] == b'=' { 0 } else { b64_val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push((n >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Validate a WireGuard key string: exactly 44 base64 chars, one pad,
/// decoding to 32 bytes.
pub fn valid_wg_key(s: &str) -> bool {
    if s.len() != 44 || !s.ends_with('=') {
        return false;
    }
    matches!(b64_decode(s), Some(v) if v.len() == 32)
}

/// Derive the WireGuard public key (b64) from a private key (b64).
/// Returns None if the private key is malformed.
pub fn wg_public_from_private(private_b64: &str) -> Option<String> {
    let raw = b64_decode(private_b64)?;
    let arr: [u8; 32] = raw.try_into().ok()?;
    Some(b64_encode(&x25519_public_key(&arr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn rfc7748_vector_1() {
        let k = hex_decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = hex_decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out = x25519(&k.try_into().unwrap(), &u.try_into().unwrap());
        assert_eq!(
            hex_encode(&out),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn rfc7748_vector_2() {
        let k = hex_decode("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = hex_decode("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let out = x25519(&k.try_into().unwrap(), &u.try_into().unwrap());
        assert_eq!(
            hex_encode(&out),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn rfc7748_iterated_1() {
        // start k = u = 0900...00; one iteration
        let mut k = [0u8; 32];
        k[0] = 9;
        let out = x25519(&k, &k);
        assert_eq!(
            hex_encode(&out),
            "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
        );
    }

    #[test]
    fn rfc7748_iterated_1000() {
        // v0.10.2: the RFC's full 1,000-iteration test — the point is
        // that a 1-bit input difference propagates, so any carry or
        // cswap bug that the short vectors miss shows up here. The
        // expected value was computed with an INDEPENDENT
        // implementation (python-cryptography / OpenSSL X25519); the
        // 1-iteration value above cross-validates the reference run.
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for _ in 0..1000 {
            let out = x25519(&k, &u);
            u = k;
            k = out;
        }
        assert_eq!(
            hex_encode(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    fn rfc7748_dh_alice_base_point() {
        // Alice's private key -> her public key = X25519(a, 9).
        let a = hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let out = x25519_public_key(&a.try_into().unwrap());
        assert_eq!(
            hex_encode(&out),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn rfc7748_dh_shared_secret() {
        let a: [u8; 32] = hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .try_into()
            .unwrap();
        let b: [u8; 32] = hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
            .try_into()
            .unwrap();
        let ka = x25519_public_key(&a);
        let kb = x25519_public_key(&b);
        let s1 = x25519(&a, &kb);
        let s2 = x25519(&b, &ka);
        assert_eq!(hex_encode(&s1), hex_encode(&s2));
        assert_eq!(hex_encode(&s1), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    }

    #[test]
    fn base64_roundtrip_and_rejects() {
        assert_eq!(b64_encode(b""), "");
        let data: Vec<u8> = (0u8..=255).collect();
        let enc = b64_encode(&data);
        assert_eq!(b64_decode(&enc).unwrap(), data);
        assert!(b64_decode("AAAA").is_some());
        assert!(b64_decode("AAA=").is_some());
        assert!(b64_decode("AA==").is_some());
        assert!(b64_decode("A").is_none());
        assert!(b64_decode("AAA").is_none());
        assert!(b64_decode("A=AA").is_none());
        assert!(b64_decode("AA=A").is_none());
        assert!(b64_decode("AA =").is_none());
        assert!(b64_decode("AAAAA").is_none());
        assert!(b64_decode("AAAA====").is_none());
        assert!(b64_decode("AAAA=").is_none());
    }

    #[test]
    fn wg_key_helpers() {
        let priv_hex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        let priv_raw = hex_decode(priv_hex);
        let priv_b64 = b64_encode(&priv_raw);
        assert_eq!(priv_b64, "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=");
        assert!(valid_wg_key(&priv_b64));
        assert_eq!(
            wg_public_from_private(&priv_b64).unwrap(),
            b64_encode(&hex_decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        );
        assert!(!valid_wg_key("short"));
        // wrong length (no pad)
        assert!(!valid_wg_key("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25Lc"));
        // bad charset
        assert!(!valid_wg_key("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25Lc?"));
        assert!(wg_public_from_private("not base64!!").is_none());
    }
}
