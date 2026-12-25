//! Flow (F2): one keyboard and mouse for all your computers. The pure parts,
//! shared by the daemon and the simulator:
//!
//! - [`desk`]: each device's screens and the edges it links to its
//!   neighbours (signed in the log as [`crate::OpKind::Desk`]); which links
//!   both sides agree on; where a crossing lands; push-through; the same
//!   cursor speed on every screen.
//! - [`keys`]: the key-state machine on the controlling device. A key
//!   belongs to the device where it went down; modifiers carry across.
//! - [`session`]: the messages of the `tether-input/1` connection and the
//!   controlled device's state machine (consent, one controller at a time,
//!   heartbeats, rate limits, local input wins, release on any end).
//!
//! Design: `docs/flow-design.md`. Whoever controls the keyboard can do
//! anything the user can, so a device injects input only from a peer holding
//! an `input.control` grant it signed itself (or an "allow once" it gave),
//! in a session it accepted, along a link both devices placed.

pub mod desk;
pub mod keys;
pub mod session;

pub use desk::{Desk, Edge, EdgeLink, Links, Point, Screen, Side, Span};
pub use keys::{Act, Button, Input, Keys};
pub use session::{Controlled, Gate, Inject, Message, SessionId};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::Capability;
    use crate::{DeviceKey, OpKind, OpLog};

    fn screen(id: u32) -> Screen {
        Screen { id, px: (1920, 1080), mm: (0, 0), scale: 100, primary: true }
    }

    #[test]
    fn desks_and_grants_come_from_the_log() {
        let mut a = OpLog::new(DeviceKey::for_test(1));
        let mut b = OpLog::new(DeviceKey::for_test(2));
        let (ia, ib) = (a.me(), b.me());
        a.append_local(OpKind::DeviceAdded { device: ib, name: "b".into() }, 1_000).unwrap();
        b.set_root(ia);
        a.append_local(OpKind::Desk(Desk { screens: vec![screen(0)], links: vec![] }), 2_000).unwrap();
        a.append_local(OpKind::Desk(Desk { screens: vec![screen(1)], links: vec![] }), 3_000).unwrap();
        // An out-of-limits desk is refused before it is signed.
        let bad = Desk { screens: vec![screen(0), screen(0)], links: vec![] };
        assert!(a.append_local(OpKind::Desk(bad), 4_000).is_err());
        a.append_local(OpKind::Grant { to: ib, cap: Capability::InputControl, allowed: true }, 5_000).unwrap();
        for op in a.all_ops().cloned().collect::<Vec<_>>() {
            b.apply_remote(op, 6_000);
        }
        let desks = b.desks();
        assert_eq!(desks.len(), 1);
        assert_eq!(desks[&ia].screens[0].id, 1, "the latest desk counts");
        assert!(b.grants().contains(&(ia, ib, Capability::InputControl)));
    }
}
