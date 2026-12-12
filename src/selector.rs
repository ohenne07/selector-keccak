//! Signature normalization and selector derivation.

use crate::keccak::keccak256;

/// Remove insignificant whitespace and validate the shape of a signature.
pub fn normalize(signature: &str) -> Option<String> {
    let compact: String = signature.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let open = compact.find('(')?;
    let name = &compact[..open];
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    if !compact.ends_with(')') {
        return None;
    }
    Some(compact)
}

/// Derive the 4-byte selector for a signature.
pub fn selector(signature: &str) -> Option<[u8; 4]> {
    let normalized = normalize(signature)?;
    let digest = keccak256(normalized.as_bytes());
    Some([digest[0], digest[1], digest[2], digest[3]])
}

/// Lowercase `0x`-prefixed hex rendering of a byte slice.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Printable output line: selector, two spaces, normalized signature.
pub fn format_line(bytes: &[u8; 4], signature: &str) -> String {
    let normalized = normalize(signature).unwrap_or_else(|| String::from(signature));
    format!("{}  {}", to_hex(bytes), normalized)
}

#[cfg(test)]
mod tests {
    use super::{format_line, normalize, selector, to_hex};

    #[test]
    fn known_selectors() {
        assert_eq!(
            to_hex(&selector("transfer(address,uint256)").unwrap()),
            "0xa9059cbb"
        );
        assert_eq!(to_hex(&selector("balanceOf(address)").unwrap()), "0x70a08231");
        assert_eq!(
            to_hex(&selector("approve(address,uint256)").unwrap()),
            "0x095ea7b3"
        );
        assert_eq!(to_hex(&selector("totalSupply()").unwrap()), "0x18160ddd");
        assert_eq!(
            to_hex(&selector("allowance(address,address)").unwrap()),
            "0xdd62ed3e"
        );
    }

    #[test]
    fn whitespace_is_compacted() {
        assert_eq!(
            normalize("transfer ( address , uint256 )").as_deref(),
            Some("transfer(address,uint256)")
        );
        assert_eq!(
            to_hex(&selector("transfer (address, uint256)").unwrap()),
            "0xa9059cbb"
        );
    }

    #[test]
    fn output_line_is_normalized() {
        let bytes = selector("balanceOf( address )").unwrap();
        assert_eq!(
            format_line(&bytes, "balanceOf( address )"),
            "0x70a08231  balanceOf(address)"
        );
    }

    #[test]
    fn rejects_malformed() {
        assert!(selector("").is_none());
        assert!(selector("transfer").is_none());
        assert!(selector("(uint256)").is_none());
        assert!(selector("transfer(address,uint256").is_none());
        assert!(selector("trans-fer(uint256)").is_none());
    }
}
