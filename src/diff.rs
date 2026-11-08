//! Line diff (LCS-based) for `omnid diff` — candidate vs committed,
//! compared over the normalized TOML serialization so formatting noise
//! never shows up as a change.

pub fn unified(a: &str, b: &str) -> String {
    let al: Vec<&str> = a.lines().collect();
    let bl: Vec<&str> = b.lines().collect();
    let (n, m) = (al.len(), bl.len());

    // O(n*m) LCS is fine here: configs are small (hundreds of lines).
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if al[i] == bl[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = String::new();
    let (mut i, mut j) = (0usize, 0usize);
    let mut del = 0usize;
    let mut add = 0usize;
    while i < n && j < m {
        if al[i] == bl[j] {
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push_str(&format!("  - {}\n", al[i]));
            del += 1;
            i += 1;
        } else {
            out.push_str(&format!("  + {}\n", bl[j]));
            add += 1;
            j += 1;
        }
    }
    while i < n {
        out.push_str(&format!("  - {}\n", al[i]));
        del += 1;
        i += 1;
    }
    while j < m {
        out.push_str(&format!("  + {}\n", bl[j]));
        add += 1;
        j += 1;
    }
    if del == 0 && add == 0 {
        out.push_str("  (no changes)\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_detects_removal_and_addition() {
        let d = unified("a\nb\nc\n", "a\nc\nd\n");
        assert!(d.contains("- b"));
        assert!(d.contains("+ d"));
        assert!(!d.contains("- a"));
    }

    #[test]
    fn diff_identical() {
        let d = unified("x\n", "x\n");
        assert!(d.contains("(no changes)"));
    }
}
