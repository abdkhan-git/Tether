//! The key-state machine on the controlling device.
//!
//! Rule: **a key belongs to the device where it went down.** Its key-up goes
//! there even if the cursor has crossed since. Modifiers held during a
//! crossing are also pressed on the new device, so Ctrl-click right after
//! crossing works, and each device gets its own key-up (modifiers are never
//! pressed on the controlling device itself, so a crash there cannot leave
//! one down). No crossing while a
//! mouse button is held. When a session ends, the controlled device releases
//! what it pressed by itself; [`Keys::lost`] forgets that device here, so no
//! key-up is ever sent to it for a key it no longer holds.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::DeviceId;

/// Keys and buttons held at once, per device; more are refused.
pub const MAX_HELD: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Button {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// A physical key (its scan code, `0xE0__` for extended keys) or a mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Input {
    Key(u16),
    Button(Button),
}

impl Input {
    pub fn within_limits(self) -> bool {
        match self {
            Input::Key(code) => matches!(code & 0xFF00, 0 | 0xE000) && code & 0xFF != 0,
            Input::Button(_) => true,
        }
    }

    /// Ctrl, Shift, Alt and Win, left and right.
    pub fn is_modifier(self) -> bool {
        matches!(self, Input::Key(0x1D | 0xE01D | 0x2A | 0x36 | 0x38 | 0xE038 | 0xE05B | 0xE05C))
    }
}

/// What to do with one physical event, or with one held modifier on a crossing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Let the physical event through on this device (the cursor is home
    /// and the key went down here).
    Pass,
    /// Press, or release, on a controlled device, through its session.
    Press(DeviceId),
    Release(DeviceId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    /// Where it went down: auto-repeat goes there.
    origin: DeviceId,
    /// Where it is down now.
    at: BTreeSet<DeviceId>,
}

/// The controlling device's keys and buttons, and where the cursor is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    home: DeviceId,
    focus: DeviceId,
    held: BTreeMap<Input, Held>,
}

/// Why a crossing was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stay {
    /// A mouse button is down (a selection or a window drag stops at the edge).
    ButtonHeld,
}

impl Keys {
    pub fn new(home: DeviceId) -> Keys {
        Keys { home, focus: home, held: BTreeMap::new() }
    }

    /// The device the keyboard and mouse drive now.
    pub fn focus(&self) -> DeviceId {
        self.focus
    }

    pub fn home(&self) -> DeviceId {
        self.home
    }

    /// Is anything held down on `device`?
    pub fn holds_at(&self, device: DeviceId) -> bool {
        self.held.values().any(|h| h.at.contains(&device))
    }

    /// Every input held, with where it is down.
    pub fn held(&self) -> impl Iterator<Item = (Input, &BTreeSet<DeviceId>)> {
        self.held.iter().map(|(i, h)| (*i, &h.at))
    }

    fn act(&self, device: DeviceId, origin: DeviceId, down: bool) -> Act {
        match (device == self.home && origin == self.home, down) {
            (true, _) => Act::Pass,
            (false, true) => Act::Press(device),
            (false, false) => Act::Release(device),
        }
    }

    /// A physical key or button went down (or repeats).
    pub fn down(&mut self, input: Input) -> Vec<Act> {
        if let Some(h) = self.held.get(&input) {
            // Auto-repeat: only where it went down, and only if it still is.
            return if h.at.contains(&h.origin) { vec![self.act(h.origin, h.origin, true)] } else { vec![] };
        }
        if self.held.len() >= MAX_HELD {
            return vec![];
        }
        let focus = self.focus;
        self.held.insert(input, Held { origin: focus, at: BTreeSet::from([focus]) });
        vec![self.act(focus, focus, true)]
    }

    /// A physical key or button came up: released everywhere it is down,
    /// and nowhere else.
    pub fn up(&mut self, input: Input) -> Vec<Act> {
        let Some(h) = self.held.remove(&input) else { return vec![] };
        h.at.iter().map(|d| self.act(*d, h.origin, false)).collect()
    }

    /// The cursor crosses to `to`: held modifiers are pressed there too.
    pub fn cross(&mut self, to: DeviceId) -> Result<Vec<Act>, Stay> {
        if to == self.focus {
            return Ok(vec![]);
        }
        if self.held.keys().any(|i| matches!(i, Input::Button(_))) {
            return Err(Stay::ButtonHeld);
        }
        let mut acts = Vec::new();
        // Carried to controlled devices only: the controlling device never
        // presses keys on itself, so its own crash cannot leave one down.
        if to != self.home {
            for (input, h) in self.held.iter_mut() {
                if input.is_modifier() && !h.at.is_empty() && h.at.insert(to) {
                    acts.push(Act::Press(to));
                }
            }
        }
        self.focus = to;
        Ok(acts)
    }

    /// The session with `device` ended (it released what it held by
    /// itself): forget it, and bring the cursor home if it was there.
    pub fn lost(&mut self, device: DeviceId) {
        if device == self.home {
            return;
        }
        for h in self.held.values_mut() {
            h.at.remove(&device);
        }
        if self.focus == device {
            self.focus = self.home;
        }
    }

    /// The modifiers to press on `to` if the cursor crossed now (sent with
    /// the session's `Enter`).
    pub fn carried_to(&self, to: DeviceId) -> Vec<Input> {
        if to == self.home {
            return vec![];
        }
        self.held
            .iter()
            .filter(|(i, h)| i.is_modifier() && !h.at.is_empty() && !h.at.contains(&to))
            .map(|(i, _)| *i)
            .collect()
    }
}

/// What Tether pressed on a device, so it can release exactly that: never a
/// key-up for a key it did not press, and everything on any end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pressed {
    set: BTreeSet<Input>,
}

impl Pressed {
    /// Press `input` (a repeat of one already down is fine). False when
    /// [`MAX_HELD`] are already down: refused.
    pub fn press(&mut self, input: Input) -> bool {
        self.set.contains(&input) || (self.set.len() < MAX_HELD && self.set.insert(input))
    }

    /// Release `input` if Tether pressed it.
    pub fn release(&mut self, input: Input) -> bool {
        self.set.remove(&input)
    }

    /// Release everything, returning what was down.
    pub fn release_all(&mut self) -> Vec<Input> {
        std::mem::take(&mut self.set).into_iter().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Input> {
        self.set.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;
    use proptest::prelude::*;

    const SHIFT: Input = Input::Key(0x2A);
    const CTRL: Input = Input::Key(0x1D);
    const A: Input = Input::Key(0x1E);

    fn ids() -> (DeviceId, DeviceId, DeviceId) {
        (DeviceKey::for_test(1).id(), DeviceKey::for_test(2).id(), DeviceKey::for_test(3).id())
    }

    #[test]
    fn a_key_goes_up_where_it_went_down() {
        let (home, laptop, _) = ids();
        let mut k = Keys::new(home);
        assert_eq!(k.down(SHIFT), vec![Act::Pass]);
        assert_eq!(k.down(A), vec![Act::Pass]);
        // Crossing with Shift and A held: Shift is carried, A is not.
        assert_eq!(k.cross(laptop), Ok(vec![Act::Press(laptop)]));
        assert_eq!(k.down(A), vec![Act::Pass], "auto-repeat stays where A went down");
        assert_eq!(k.up(A), vec![Act::Pass]);
        let ups = k.up(SHIFT);
        assert_eq!(ups.len(), 2);
        assert!(ups.contains(&Act::Pass) && ups.contains(&Act::Release(laptop)), "{ups:?}");
        assert!(!k.holds_at(laptop) && !k.holds_at(home));
        // A key that went down on the laptop comes up there after going home.
        assert_eq!(k.down(CTRL), vec![Act::Press(laptop)]);
        assert_eq!(k.cross(home), Ok(vec![]), "nothing is pressed on the controlling device itself");
        assert_eq!(k.up(CTRL), vec![Act::Release(laptop)]);
        assert!(k.up(CTRL).is_empty(), "never an up without a down");
    }

    #[test]
    fn no_crossing_with_a_button_held_and_a_lost_device_gets_nothing() {
        let (home, laptop, _) = ids();
        let mut k = Keys::new(home);
        k.down(Input::Button(Button::Left));
        assert_eq!(k.cross(laptop), Err(Stay::ButtonHeld));
        assert_eq!(k.focus(), home);
        k.up(Input::Button(Button::Left));
        k.cross(laptop).unwrap();
        assert_eq!(k.down(A), vec![Act::Press(laptop)]);
        k.lost(laptop);
        assert_eq!(k.focus(), home);
        assert_eq!(k.down(A), vec![], "repeat of a key on a lost device goes nowhere");
        assert_eq!(k.up(A), vec![], "and its up is not sent");
    }

    #[test]
    fn at_most_max_held() {
        let (home, _, _) = ids();
        let mut k = Keys::new(home);
        for code in 1..=MAX_HELD as u16 {
            assert_eq!(k.down(Input::Key(code)), vec![Act::Pass]);
        }
        assert!(k.down(Input::Key(0x50)).is_empty());
        assert!(k.up(Input::Key(0x50)).is_empty());
        let mut p = Pressed::default();
        for code in 1..=MAX_HELD as u16 {
            assert!(p.press(Input::Key(code)));
        }
        assert!(!p.press(Input::Key(0x50)));
        assert!(p.press(Input::Key(1)), "a repeat is fine");
        assert!(!p.release(Input::Key(0x50)));
        assert_eq!(p.release_all().len(), MAX_HELD);
    }

    #[derive(Debug, Clone)]
    enum Ev {
        Down(u8),
        Up(u8),
        Cross(u8),
        Lost(u8),
    }

    fn ev() -> impl Strategy<Value = Ev> {
        prop_oneof![
            (0u8..12).prop_map(Ev::Down),
            (0u8..12).prop_map(Ev::Up),
            (0u8..3).prop_map(Ev::Cross),
            (1u8..3).prop_map(Ev::Lost),
        ]
    }

    proptest! {
        /// Random presses, crossings and lost sessions: every press on a
        /// device is matched by exactly one release there (or by that device
        /// releasing everything when its session is lost), no release comes
        /// without a press, and once every key is up nothing is held anywhere.
        #[test]
        fn every_press_has_exactly_one_release_on_the_same_device(evs in proptest::collection::vec(ev(), 0..200)) {
            let devs = [DeviceKey::for_test(1).id(), DeviceKey::for_test(2).id(), DeviceKey::for_test(3).id()];
            let inputs: Vec<Input> = [0x1D, 0x2A, 0x38, 0xE05B, 0x1E, 0x1F, 0x20, 0x21, 0x22]
                .into_iter().map(Input::Key)
                .chain([Button::Left, Button::Right, Button::Middle].map(Input::Button))
                .collect();
            let mut k = Keys::new(devs[0]);
            // What each device has down: home's own physical keys (passed) and
            // what Tether pressed on each device.
            let mut down: BTreeMap<DeviceId, BTreeSet<Input>> = BTreeMap::new();
            // `is_down`: whether the event behind the act is a press.
            let apply = |down: &mut BTreeMap<DeviceId, BTreeSet<Input>>, input: Input, act: Act, is_down: bool| -> Result<(), TestCaseError> {
                let (dev, press) = match act {
                    Act::Pass => (devs[0], is_down),
                    Act::Press(d) => (d, true),
                    Act::Release(d) => (d, false),
                };
                let set = down.entry(dev).or_default();
                if press {
                    set.insert(input);
                } else {
                    prop_assert!(set.remove(&input), "released {:?} on a device that did not hold it", input);
                }
                Ok(())
            };
            for e in evs {
                match e {
                    Ev::Down(i) => { let i = inputs[i as usize]; for a in k.down(i) { apply(&mut down, i, a, true)?; } }
                    Ev::Up(i) => { let i = inputs[i as usize]; for a in k.up(i) { apply(&mut down, i, a, false)?; } }
                    Ev::Cross(d) => {
                        let to = devs[d as usize];
                        let carried = k.carried_to(to);
                        let staying = to == k.focus();
                        if let Ok(acts) = k.cross(to) {
                            prop_assert_eq!(acts.len(), if staying { 0 } else { carried.len() });
                            for (i, a) in carried.into_iter().zip(acts) { apply(&mut down, i, a, true)?; }
                        }
                    }
                    Ev::Lost(d) => { k.lost(devs[d as usize]); down.remove(&devs[d as usize]); }
                }
            }
            for i in inputs.clone() { for a in k.up(i) { apply(&mut down, i, a, false)?; } }
            prop_assert!(down.values().all(BTreeSet::is_empty), "still down: {:?}", down);
        }
    }
}
