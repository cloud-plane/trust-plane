// SPDX-License-Identifier: Apache-2.0
//! What a card reports about itself, and the manifest policy it must meet
//! (design 4.1, 12.7).

use trust_ops_core::roster::tier0::{CardPolicy, Touch};

/// The user-interaction flag of the OpenPGP decryption key, as the applet
/// reports it (`uif`: 0 off, 1 on, 2 fixed, 3 cached, 4 cached-fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardTouch {
    /// No touch.
    Off,
    /// A touch per decryption.
    On,
    /// A touch per decryption, and the setting is locked.
    Fixed,
    /// One touch covers the next few seconds: weaker than `On`.
    Cached,
    /// Like `Cached`, locked.
    CachedFixed,
}

impl CardTouch {
    /// From the applet's `uif` value.
    #[must_use]
    pub fn from_uif(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::On),
            2 => Some(Self::Fixed),
            3 => Some(Self::Cached),
            4 => Some(Self::CachedFixed),
            _ => None,
        }
    }

    /// The name the manifest and the audit log use.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Fixed => "fixed",
            Self::Cached => "cached",
            Self::CachedFixed => "cached-fixed",
        }
    }

    /// Whether this setting meets a required touch level. A cached touch is
    /// weaker than `on`, so the cached modes only meet `off`.
    #[must_use]
    pub fn satisfies(self, required: Touch) -> bool {
        match required {
            Touch::Off => true,
            Touch::On => matches!(self, Self::On | Self::Fixed),
            Touch::Fixed => self == Self::Fixed,
        }
    }
}

/// What a card reports about its decryption key and PIN, without any secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardState {
    /// Touch setting of the decryption key.
    pub touch: CardTouch,
    /// PIN tries left (0: the PIN is blocked).
    pub pin_retries: u8,
}

/// Refuse a card weaker than the manifest's policy.
///
/// # Errors
/// What the card has and what the manifest requires.
pub fn enforce(serial: &str, state: &CardState, policy: &CardPolicy) -> Result<(), String> {
    if !state.touch.satisfies(policy.touch) {
        return Err(format!(
            "card {serial}: touch policy is {}, the manifest requires {}",
            state.touch.name(),
            match policy.touch {
                Touch::Off => "off",
                Touch::On => "on or fixed",
                Touch::Fixed => "fixed",
            }
        ));
    }
    if state.pin_retries == 0 {
        return Err(format!("card {serial}: the PIN is blocked (0 tries left)"));
    }
    if state.pin_retries < policy.min_pin_retries {
        return Err(format!(
            "card {serial}: {} PIN tries left, the manifest requires at least {}",
            state.pin_retries, policy.min_pin_retries
        ));
    }
    Ok(())
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    const ALL: [CardTouch; 5] = [
        CardTouch::Off,
        CardTouch::On,
        CardTouch::Fixed,
        CardTouch::Cached,
        CardTouch::CachedFixed,
    ];

    fn policy(touch: Touch, min: u8) -> CardPolicy {
        CardPolicy {
            touch,
            min_pin_retries: min,
        }
    }

    #[test]
    fn touch_levels_meet_only_what_they_are_at_least_as_strong_as() {
        // required -> the settings that satisfy it
        let table = [
            (Touch::Off, ALL.to_vec()),
            (Touch::On, vec![CardTouch::On, CardTouch::Fixed]),
            (Touch::Fixed, vec![CardTouch::Fixed]),
        ];
        for (required, meeting) in table {
            for have in ALL {
                assert_eq!(
                    have.satisfies(required),
                    meeting.contains(&have),
                    "{} against {required:?}",
                    have.name()
                );
            }
        }
    }

    #[test]
    fn uif_values_map_and_unknown_ones_do_not() {
        for (n, want) in ALL.iter().enumerate() {
            assert_eq!(CardTouch::from_uif(n as u8), Some(*want));
        }
        assert_eq!(CardTouch::from_uif(5), None);
        assert_eq!(CardTouch::from_uif(255), None);
    }

    #[test]
    fn a_weak_touch_or_a_low_pin_counter_is_refused_with_both_sides_named() {
        let ok = CardState {
            touch: CardTouch::Fixed,
            pin_retries: 3,
        };
        assert!(enforce("S", &ok, &policy(Touch::Fixed, 3)).is_ok());
        let weak = CardState {
            touch: CardTouch::Cached,
            ..ok
        };
        let e = enforce("S", &weak, &policy(Touch::On, 1)).unwrap_err();
        assert!(
            e.contains("cached") && e.contains("on or fixed") && e.contains("card S"),
            "{e}"
        );
        let low = CardState {
            pin_retries: 1,
            ..ok
        };
        let e = enforce("S", &low, &policy(Touch::On, 2)).unwrap_err();
        assert!(
            e.contains("1 PIN tries left") && e.contains("at least 2"),
            "{e}"
        );
        let blocked = CardState {
            pin_retries: 0,
            ..ok
        };
        let e = enforce("S", &blocked, &policy(Touch::Off, 1)).unwrap_err();
        assert!(e.contains("blocked"), "{e}");
        // a stronger card than required passes
        assert!(enforce("S", &ok, &policy(Touch::Off, 1)).is_ok());
    }
}
