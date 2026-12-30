//! Port list parsing: single ports, ranges, comma lists, and built-in presets.

/// The most commonly exposed ports, used by the `top` preset.
pub const TOP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 1723, 1883, 2049,
    3000, 3306, 3389, 4443, 5000, 5432, 5900, 5985, 5986, 6379, 7001, 8000, 8008, 8080, 8081, 8088,
    8443, 8888, 9000, 9090, 9200, 9300, 10000, 11211, 27017, 50000,
];

/// Parse a port spec into a sorted, de-duplicated list of ports.
///
/// Accepted forms: `80`, `80,443`, `1-1024`, `top`, `all`, and any mix such as
/// `top,8080-8090`.
pub fn parse(spec: &str) -> Result<Vec<u16>, String> {
    let mut out: Vec<u16> = Vec::new();

    for raw in spec.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            continue;
        }
        match part.to_ascii_lowercase().as_str() {
            "top" => out.extend_from_slice(TOP_PORTS),
            "all" | "full" => out.extend(1..=65535u16),
            other => {
                if let Some((a, b)) = other.split_once('-') {
                    let start: u32 = a
                        .parse()
                        .map_err(|_| format!("invalid range start: {a}"))?;
                    let end: u32 = b
                        .parse()
                        .map_err(|_| format!("invalid range end: {b}"))?;
                    if start == 0 || end == 0 || start > 65535 || end > 65535 {
                        return Err(format!("port out of range (1-65535): {other}"));
                    }
                    if start > end {
                        return Err(format!("range start > end: {other}"));
                    }
                    out.extend((start as u16)..=(end as u16));
                } else {
                    let p: u32 = other
                        .parse()
                        .map_err(|_| format!("invalid port: {part}"))?;
                    if p == 0 || p > 65535 {
                        return Err(format!("port out of range (1-65535): {part}"));
                    }
                    out.push(p as u16);
                }
            }
        }
    }

    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        return Err("empty port list".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_list() {
        assert_eq!(parse("80,443, 22").unwrap(), vec![22, 80, 443]);
    }

    #[test]
    fn range_and_dedupe() {
        assert_eq!(parse("80-82,81").unwrap(), vec![80, 81, 82]);
    }

    #[test]
    fn top_preset_is_sorted_unique() {
        let v = parse("top").unwrap();
        let mut sorted = v.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(v, sorted);
        assert!(v.contains(&443));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("abc").is_err());
        assert!(parse("0").is_err());
        assert!(parse("70000").is_err());
        assert!(parse("100-50").is_err());
    }

    #[test]
    fn all_ports_count() {
        assert_eq!(parse("all").unwrap().len(), 65535);
    }
}
