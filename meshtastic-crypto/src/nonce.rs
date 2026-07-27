//! Internal nonce/IV construction, byte-exact to the Meshtastic firmware
//! (`CryptoEngine::initNonce`). Written once here and unit-tested in isolation so
//! the layout is verified independently of the ciphers that consume it.

/// Builds the 16-byte AES-CTR initial counter block for a channel message.
///
/// Layout: `packet_id` as a little-endian `u64` in bytes 0–7 (the id is a `u32`,
/// so bytes 4–7 are zero), the sender node-num as a little-endian `u32` in bytes
/// 8–11, and the block counter in bytes 12–15 starting at zero.
pub(crate) fn channel_iv(packet_id: u32, sender: u32) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0..8].copy_from_slice(&u64::from(packet_id).to_le_bytes());
    iv[8..12].copy_from_slice(&sender.to_le_bytes());
    // iv[12..16] stay zero (CTR counter start).
    iv
}

/// Builds the 13-byte AES-CCM nonce for a PKC direct message.
///
/// Starts from the same 16-byte block as [`channel_iv`], then overwrites bytes
/// 4–7 with the little-endian extra-nonce and truncates to 13 bytes.
pub(crate) fn pkc_nonce(packet_id: u32, sender: u32, extra_nonce: u32) -> [u8; 13] {
    let mut block = channel_iv(packet_id, sender);
    block[4..8].copy_from_slice(&extra_nonce.to_le_bytes());
    let mut nonce = [0u8; 13];
    nonce.copy_from_slice(&block[0..13]);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_iv_layout_is_byte_exact() {
        let iv = channel_iv(0x0403_0201, 0x0807_0605);
        assert_eq!(
            iv,
            [
                0x01, 0x02, 0x03, 0x04, // packet_id LE (low 4 of u64)
                0x00, 0x00, 0x00, 0x00, // high 4 of the widened u64
                0x05, 0x06, 0x07, 0x08, // sender LE
                0x00, 0x00, 0x00, 0x00, // counter start
            ]
        );
    }

    #[test]
    fn pkc_nonce_overwrites_bytes_4_to_7_and_truncates_to_13() {
        let nonce = pkc_nonce(0x0403_0201, 0x0807_0605, 0x0C0B_0A09);
        assert_eq!(
            nonce,
            [
                0x01, 0x02, 0x03, 0x04, // packet_id LE
                0x09, 0x0A, 0x0B, 0x0C, // extra_nonce LE, overwriting bytes 4-7
                0x05, 0x06, 0x07, 0x08, // sender LE
                0x00, // byte 12 (of 13)
            ]
        );
    }

    #[test]
    fn channel_iv_zero_inputs() {
        assert_eq!(channel_iv(0, 0), [0u8; 16]);
    }
}
