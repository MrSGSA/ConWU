//! Ordered desktop bindings shared by the settings service and the native player.
//! A Windows virtual key in the low byte, then Ctrl, Alt and Shift.
pub(crate) fn valid_chord(chord: u16) -> bool {
    let key = chord & 255;
    chord <= 0x7ff && !matches!(chord, 0x143 | 0x156 | 0x158 | 0x141 | 0x15a | 0x273 | 0x157 | 0x557 | 0x354 | 0x152)
        && (matches!(key, 112..=123) || chord & 0x300 != 0 && matches!(key, 48..=57 | 65..=90))
}

pub(crate) fn default_hotkeys() -> [u16; 5] {
    [0x75a, 0x744, 0x758, 0x751, 0x553]
}

pub(crate) fn valid_hotkeys(keys: &[u16; 5]) -> bool {
    keys.iter().enumerate().all(|(i, &key)| valid_chord(key) && !keys[..i].contains(&key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcuts_are_distinct_and_leave_local_file_copy_available() {
        let mut keys = default_hotkeys();
        assert!(valid_hotkeys(&keys));
        keys[0] = keys[3];
        assert!(!valid_hotkeys(&keys));
        for reserved in [0, 0x141, 0x143, 0x156, 0x158, 0x273, 0x800, 65] {
            assert!(!valid_chord(reserved));
        }
        assert!(valid_chord(112) && valid_chord(0x142));
    }
}
