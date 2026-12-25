//! Sessions on the `tether-input/1` connection: the messages, and the
//! controlled device's state machine.
//!
//! A controlling device sends `Enter`; the controlled device accepts only if
//! Flow is on there, it signed an `input.control` grant for that device (or
//! gave an "allow once"), the crossing follows a link both sides placed, its
//! own cursor is at home, and nobody else controls it. Then key, button and
//! wheel events arrive in order on one reliable stream, pointer positions as
//! datagrams (latest wins), and heartbeats keep the session alive. Whatever
//! ends a session (a `Leave`, silence, the grant withdrawn, a flood, the
//! user touching this device, Ctrl+Alt+Pause), the controlled device
//! releases everything it pressed, by itself.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::desk::{Edge, Point, MAX_SCREEN_PX};
use super::keys::{Input, Pressed, MAX_HELD};
use crate::DeviceId;

pub const MAX_MESSAGE_BYTES: usize = 256;
/// The controlling device sends a heartbeat this often...
pub const HEARTBEAT_MS: u64 = 50;
/// ...and a session silent this long is over.
pub const GONE_MS: u64 = 250;
/// Pointer datagrams accepted per session per second; extras are dropped.
pub const MAX_POINTER_PER_SECOND: u32 = 1_000;
/// Key, button and wheel events per session per second; more ends the
/// session (no human types that fast).
pub const MAX_INPUTS_PER_SECOND: u32 = 200;
/// After the user touches the controlled device, remote input waits this long.
pub const LOCAL_PAUSE_MS: u64 = 1_000;
/// An "allow once" answer is good for this long, for one session.
pub const PROMPT_MS: u64 = 30_000;
/// Session ids remembered, so an old one is never accepted again.
pub const MAX_SEEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(pub [u8; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// Flow is off on this device.
    Off,
    /// No grant, and no "allow once": the daemon may ask the user.
    NoConsent,
    /// Another device controls it, or its own cursor is on another device.
    Busy,
    /// The crossing does not follow a link both devices placed.
    NotLinked,
    /// The user touched this device a moment ago.
    Paused,
    /// Locked, or on the secure desktop: input cannot be injected.
    Locked,
    /// A session id seen before (a replay, or a stale retry).
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    /// Controller to controlled: the cursor arrives at `at` through `edge`,
    /// with these modifiers held (they are pressed there too).
    Enter {
        session: SessionId,
        at: Point,
        edge: Edge,
        carried: Vec<Input>,
    },
    Accept {
        session: SessionId,
    },
    Refuse {
        session: SessionId,
        why: Refusal,
    },
    /// Either way: the session is over (or was never known).
    Leave {
        session: SessionId,
    },
    Heartbeat {
        session: SessionId,
    },
    /// A datagram: the absolute position, latest `seq` wins.
    Pointer {
        session: SessionId,
        seq: u64,
        at: Point,
    },
    /// On the stream, `seq` 1, 2, 3 ... with no gaps.
    Input {
        session: SessionId,
        seq: u64,
        input: Input,
        down: bool,
    },
    Wheel {
        session: SessionId,
        seq: u64,
        dx: i16,
        dy: i16,
    },
}

impl Message {
    pub fn session(&self) -> SessionId {
        match self {
            Message::Enter { session, .. }
            | Message::Accept { session }
            | Message::Refuse { session, .. }
            | Message::Leave { session }
            | Message::Heartbeat { session }
            | Message::Pointer { session, .. }
            | Message::Input { session, .. }
            | Message::Wheel { session, .. } => *session,
        }
    }

    pub fn within_limits(&self) -> bool {
        let point_ok = |p: &Point| p.x < MAX_SCREEN_PX && p.y < MAX_SCREEN_PX;
        match self {
            Message::Enter { at, carried, .. } => {
                point_ok(at)
                    && carried.len() <= MAX_HELD
                    && carried.iter().all(|i| i.within_limits() && i.is_modifier())
            }
            Message::Pointer { at, .. } => point_ok(at),
            Message::Input { input, .. } => input.within_limits(),
            _ => true,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("messages always serialise")
    }

    /// Bounded, exact (no trailing bytes) and within limits, or nothing.
    pub fn decode(bytes: &[u8]) -> Option<Message> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return None;
        }
        match postcard::take_from_bytes::<Message>(bytes) {
            Ok((m, rest)) if rest.is_empty() && m.within_limits() => Some(m),
            _ => None,
        }
    }
}

/// What the controlled device knows about the sender of a message, from its
/// own log and state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Gate {
    /// This device's own latest `input.control` grant to the sender says
    /// allowed, and both are active members.
    pub granted: bool,
    /// The arrival follows a link both devices' desks agree on.
    pub linked: bool,
    /// This device's own cursor is on another device.
    pub away: bool,
    /// Locked or on the secure desktop.
    pub locked: bool,
}

/// What to do to this device's input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inject {
    Press(Input),
    Release(Input),
    Move(Point),
    Wheel { dx: i16, dy: i16 },
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Left,
    Silent,
    Withdrawn,
    Replaced,
    Flood,
    OutOfOrder,
    LocalInput,
    Stopped,
    TurnedOff,
    /// The connection it ran on closed.
    Disconnected,
}

/// The result of one event: what to inject, what to answer, and whether a
/// session began or ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub inject: Vec<Inject>,
    pub reply: Option<Message>,
    pub accepted: Option<(DeviceId, SessionId)>,
    pub ended: Option<(DeviceId, SessionId, End)>,
}

/// A fixed one-second window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Window {
    start: u64,
    count: u32,
}

impl Window {
    fn allow(&mut self, now: u64, max: u32) -> bool {
        if now >= self.start + 1_000 {
            *self = Window { start: now, count: 0 };
        }
        self.count += 1;
        self.count <= max
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Active {
    from: DeviceId,
    id: SessionId,
    /// Allowed by an "allow once" rather than a grant.
    once: bool,
    heard_ms: u64,
    next_seq: u64,
    pointer_seq: u64,
    pressed: Pressed,
    pointer: Window,
    inputs: Window,
}

/// The controlled device's side: at most one session at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Controlled {
    on: bool,
    session: Option<Active>,
    paused_until_ms: u64,
    /// "Allow once" answers: device -> good until.
    permits: BTreeMap<DeviceId, u64>,
    /// Session ids accepted before, newest last: never accepted again.
    seen: VecDeque<SessionId>,
}

impl Controlled {
    /// Off, as every device starts.
    pub fn new() -> Controlled {
        Controlled::default()
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn set_on(&mut self, on: bool) -> Outcome {
        self.on = on;
        if on {
            Outcome::default()
        } else {
            self.end(End::TurnedOff)
        }
    }

    /// The user answered "Allow once" for `from`: good for its next session.
    pub fn allow_once(&mut self, from: DeviceId, now: u64) {
        self.permits.insert(from, now + PROMPT_MS);
    }

    /// Who controls this device now.
    pub fn controller(&self) -> Option<(DeviceId, SessionId)> {
        self.session.as_ref().map(|a| (a.from, a.id))
    }

    /// Everything Tether holds down here now.
    pub fn pressed(&self) -> Vec<Input> {
        self.session.as_ref().map(|a| a.pressed.iter().copied().collect()).unwrap_or_default()
    }

    fn end(&mut self, why: End) -> Outcome {
        let Some(mut a) = self.session.take() else { return Outcome::default() };
        let inject = a.pressed.release_all().into_iter().map(Inject::Release).collect();
        let quiet = matches!(why, End::Left | End::Replaced | End::Disconnected);
        let reply = (!quiet).then_some(Message::Leave { session: a.id });
        Outcome { inject, reply, accepted: None, ended: Some((a.from, a.id, why)) }
    }

    /// A message from `from` (an authenticated member) at `now`.
    pub fn handle(&mut self, from: DeviceId, msg: &Message, now: u64, gate: Gate) -> Outcome {
        if !msg.within_limits() {
            return Outcome::default();
        }
        match msg {
            Message::Enter { session, at, carried, .. } => self.enter(from, *session, *at, carried, now, gate),
            Message::Accept { .. } | Message::Refuse { .. } => Outcome::default(),
            _ => self.event(from, msg, now, gate),
        }
    }

    fn enter(
        &mut self,
        from: DeviceId,
        session: SessionId,
        at: Point,
        carried: &[Input],
        now: u64,
        gate: Gate,
    ) -> Outcome {
        let refuse = |why| Outcome { reply: Some(Message::Refuse { session, why }), ..Outcome::default() };
        let once = !gate.granted && self.permits.get(&from).is_some_and(|until| now <= *until);
        let busy = self.session.as_ref().is_some_and(|a| a.from != from && now <= a.heard_ms + GONE_MS);
        let why = if !self.on {
            Some(Refusal::Off)
        } else if gate.locked {
            Some(Refusal::Locked)
        } else if now < self.paused_until_ms {
            Some(Refusal::Paused)
        } else if gate.away || busy {
            Some(Refusal::Busy)
        } else if !gate.granted && !once {
            Some(Refusal::NoConsent)
        } else if self.seen.contains(&session) {
            Some(Refusal::Stale)
        } else if !gate.linked {
            Some(Refusal::NotLinked)
        } else {
            None
        };
        if let Some(why) = why {
            return refuse(why);
        }
        let mut out = self.end(End::Replaced);
        if self.seen.len() >= MAX_SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back(session);
        if once {
            self.permits.remove(&from);
        }
        let mut a = Active {
            from,
            id: session,
            once,
            heard_ms: now,
            next_seq: 1,
            pointer_seq: 0,
            pressed: Pressed::default(),
            pointer: Window::default(),
            inputs: Window::default(),
        };
        for m in carried {
            if a.pressed.press(*m) {
                out.inject.push(Inject::Press(*m));
            }
        }
        out.inject.push(Inject::Move(at));
        self.session = Some(a);
        out.reply = Some(Message::Accept { session });
        out.accepted = Some((from, session));
        out
    }

    fn event(&mut self, from: DeviceId, msg: &Message, now: u64, gate: Gate) -> Outcome {
        let session = msg.session();
        let Some(a) = self.session.as_mut().filter(|a| a.id == session && a.from == from) else {
            // Not a session here (ended, replayed, someone else's): drop it,
            // and tell the sender it is gone (a stray Leave needs no answer).
            let reply = (!matches!(msg, Message::Leave { .. })).then_some(Message::Leave { session });
            return Outcome { reply, ..Outcome::default() };
        };
        if !gate.granted && !a.once {
            return self.end(End::Withdrawn);
        }
        a.heard_ms = now;
        let mut out = Outcome::default();
        match *msg {
            Message::Leave { .. } => return self.end(End::Left),
            // Echoed, so the controlling device notices a dead link too.
            Message::Heartbeat { .. } => out.reply = Some(Message::Heartbeat { session }),
            Message::Pointer { seq, at, .. } => {
                if seq > a.pointer_seq && a.pointer.allow(now, MAX_POINTER_PER_SECOND) {
                    a.pointer_seq = seq;
                    out.inject.push(Inject::Move(at));
                }
            }
            Message::Input { seq, .. } | Message::Wheel { seq, .. } => {
                if seq != a.next_seq {
                    return self.end(End::OutOfOrder);
                }
                a.next_seq += 1;
                if !a.inputs.allow(now, MAX_INPUTS_PER_SECOND) {
                    return self.end(End::Flood);
                }
                match *msg {
                    Message::Input { input, down: true, .. } if a.pressed.press(input) => {
                        out.inject.push(Inject::Press(input))
                    }
                    Message::Input { input, down: false, .. } if a.pressed.release(input) => {
                        out.inject.push(Inject::Release(input))
                    }
                    Message::Wheel { dx, dy, .. } => out.inject.push(Inject::Wheel { dx, dy }),
                    _ => {}
                }
            }
            _ => {}
        }
        out
    }

    /// The connection to `from` closed: a session lives on one connection,
    /// so its session (if any) is over. A key-up lost with the connection
    /// would otherwise leave a key down here.
    pub fn disconnected(&mut self, from: DeviceId) -> Outcome {
        match &self.session {
            Some(a) if a.from == from => self.end(End::Disconnected),
            _ => Outcome::default(),
        }
    }

    /// Time passes: a silent session is over.
    pub fn tick(&mut self, now: u64) -> Outcome {
        match &self.session {
            Some(a) if now > a.heard_ms + GONE_MS => self.end(End::Silent),
            _ => Outcome::default(),
        }
    }

    /// The user touched this device's own keyboard, mouse or touchpad: local
    /// input wins. Everything is released and remote input waits a moment.
    pub fn local_input(&mut self, now: u64) -> Outcome {
        self.paused_until_ms = now + LOCAL_PAUSE_MS;
        self.end(End::LocalInput)
    }

    /// Ctrl+Alt+Pause on this device: end the session and turn Flow off
    /// here until it is turned on again.
    pub fn stop(&mut self) -> Outcome {
        self.on = false;
        self.end(End::Stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;

    const S1: SessionId = SessionId([1; 16]);
    const S2: SessionId = SessionId([2; 16]);
    const CTRL: Input = Input::Key(0x1D);
    const A: Input = Input::Key(0x1E);
    const AT: Point = Point { screen: 0, x: 0, y: 500 };
    const OK: Gate = Gate { granted: true, linked: true, away: false, locked: false };

    fn ids() -> (DeviceId, DeviceId) {
        (DeviceKey::for_test(1).id(), DeviceKey::for_test(2).id())
    }

    fn enter(session: SessionId, carried: Vec<Input>) -> Message {
        Message::Enter { session, at: AT, edge: Edge::Left, carried }
    }

    fn key(session: SessionId, seq: u64, input: Input, down: bool) -> Message {
        Message::Input { session, seq, input, down }
    }

    fn on() -> Controlled {
        let mut c = Controlled::new();
        c.set_on(true);
        c
    }

    #[test]
    fn nothing_is_injected_without_consent() {
        let (desk, _) = ids();
        let mut c = Controlled::new();
        let refused = |o: Outcome, why| o.reply == Some(Message::Refuse { session: S1, why }) && o.inject.is_empty();
        assert!(refused(c.handle(desk, &enter(S1, vec![]), 0, OK), Refusal::Off), "off by default");
        c.set_on(true);
        assert!(refused(c.handle(desk, &enter(S1, vec![]), 0, Gate { granted: false, ..OK }), Refusal::NoConsent));
        assert!(refused(c.handle(desk, &enter(S1, vec![]), 0, Gate { linked: false, ..OK }), Refusal::NotLinked));
        assert!(refused(c.handle(desk, &enter(S1, vec![]), 0, Gate { away: true, ..OK }), Refusal::Busy));
        assert!(refused(c.handle(desk, &enter(S1, vec![]), 0, Gate { locked: true, ..OK }), Refusal::Locked));
        // Events without a session are dropped, and answered with Leave.
        let o = c.handle(desk, &key(S1, 1, A, true), 0, OK);
        assert!(o.inject.is_empty());
        assert_eq!(o.reply, Some(Message::Leave { session: S1 }));
    }

    #[test]
    fn allow_once_is_good_for_one_session() {
        let (desk, _) = ids();
        let mut c = on();
        let no = Gate { granted: false, ..OK };
        c.allow_once(desk, 0);
        assert!(c.handle(desk, &enter(S1, vec![]), 1_000, no).accepted.is_some());
        assert_eq!(c.handle(desk, &key(S1, 1, A, true), 1_001, no).inject, vec![Inject::Press(A)]);
        let ended = c.handle(desk, &Message::Leave { session: S1 }, 1_002, no);
        assert_eq!(ended.inject, vec![Inject::Release(A)]);
        assert!(c.handle(desk, &enter(S2, vec![]), 1_003, no).accepted.is_none(), "used up");
        c.allow_once(desk, 2_000);
        assert!(c.handle(desk, &enter(S2, vec![]), 2_000 + PROMPT_MS + 1, no).accepted.is_none(), "expired");
    }

    #[test]
    fn every_end_releases_what_was_pressed_and_nothing_else() {
        let (desk, other) = ids();
        type Ender = fn(&mut Controlled, DeviceId, u64) -> Outcome;
        let enders: [(End, Ender); 8] = [
            (End::Disconnected, |c, d, _| c.disconnected(d)),
            (End::Left, |c, d, now| c.handle(d, &Message::Leave { session: S1 }, now, OK)),
            (End::Silent, |c, _, now| c.tick(now + GONE_MS + 1)),
            (End::Withdrawn, |c, d, now| {
                c.handle(d, &Message::Heartbeat { session: S1 }, now, Gate { granted: false, ..OK })
            }),
            (End::Replaced, |c, d, now| c.handle(d, &enter(S2, vec![]), now, OK)),
            (End::LocalInput, |c, _, now| c.local_input(now)),
            (End::Stopped, |c, _, _| c.stop()),
            (End::TurnedOff, |c, _, _| c.set_on(false)),
        ];
        for (why, ender) in enders {
            let mut c = on();
            let o = c.handle(desk, &enter(S1, vec![CTRL]), 0, OK);
            assert_eq!(o.inject, vec![Inject::Press(CTRL), Inject::Move(AT)]);
            assert_eq!(c.handle(desk, &key(S1, 1, A, true), 10, OK).inject, vec![Inject::Press(A)]);
            assert!(
                c.handle(desk, &key(S1, 2, Input::Key(0x30), false), 20, OK).inject.is_empty(),
                "never an up for a key not pressed"
            );
            // Someone else cannot end it, or type into it.
            assert!(c.handle(other, &Message::Leave { session: S1 }, 30, OK).ended.is_none());
            assert!(c.handle(other, &key(S1, 3, A, false), 30, OK).inject.is_empty());
            let o = ender(&mut c, desk, 40);
            let mut released: Vec<Inject> = o.inject.into_iter().filter(|i| matches!(i, Inject::Release(_))).collect();
            released.sort_by_key(|i| format!("{i:?}"));
            assert_eq!(released, vec![Inject::Release(CTRL), Inject::Release(A)], "{why:?}");
            assert_eq!(o.ended.map(|e| e.2), Some(why));
            assert!(c.pressed().is_empty() || why == End::Replaced, "{why:?}");
        }
    }

    #[test]
    fn one_controller_at_a_time() {
        let (desk, laptop) = ids();
        let mut c = on();
        assert!(c.handle(desk, &enter(S1, vec![]), 0, OK).accepted.is_some());
        let o = c.handle(laptop, &enter(S2, vec![]), 100, OK);
        assert_eq!(o.reply, Some(Message::Refuse { session: S2, why: Refusal::Busy }));
        // Once the first falls silent, another may take over.
        assert!(c.handle(laptop, &enter(S2, vec![]), 100 + GONE_MS + 1, OK).accepted.is_some());
        assert_eq!(c.controller(), Some((laptop, S2)));
    }

    #[test]
    fn a_session_id_is_never_accepted_twice() {
        let (desk, _) = ids();
        let mut c = on();
        assert!(c.handle(desk, &enter(S1, vec![]), 0, OK).accepted.is_some());
        let again = c.handle(desk, &enter(S1, vec![CTRL]), 10, OK);
        assert_eq!(again.reply, Some(Message::Refuse { session: S1, why: Refusal::Stale }));
        assert!(again.inject.is_empty() && c.controller() == Some((desk, S1)), "the session carries on untouched");
        c.handle(desk, &Message::Leave { session: S1 }, 20, OK);
        let replay = c.handle(desk, &enter(S1, vec![]), 30, OK);
        assert_eq!(replay.reply, Some(Message::Refuse { session: S1, why: Refusal::Stale }));
        assert!(c.controller().is_none());
    }

    #[test]
    fn local_input_wins_for_a_moment() {
        let (desk, _) = ids();
        let mut c = on();
        c.handle(desk, &enter(S1, vec![]), 0, OK);
        c.local_input(100);
        let o = c.handle(desk, &enter(S2, vec![]), 200, OK);
        assert_eq!(o.reply, Some(Message::Refuse { session: S2, why: Refusal::Paused }));
        assert!(c.handle(desk, &enter(S2, vec![]), 100 + LOCAL_PAUSE_MS, OK).accepted.is_some());
    }

    #[test]
    fn floods_gaps_and_stale_pointers() {
        let (desk, _) = ids();
        let mut c = on();
        c.handle(desk, &enter(S1, vec![]), 0, OK);
        // Latest pointer wins; an older one is dropped.
        let ptr = |seq, x| Message::Pointer { session: S1, seq, at: Point { screen: 0, x, y: 1 } };
        assert_eq!(c.handle(desk, &ptr(5, 10), 1, OK).inject.len(), 1);
        assert!(c.handle(desk, &ptr(4, 20), 2, OK).inject.is_empty());
        // Pointer floods are dropped, the session lives.
        let moved = (6..2_000).filter(|s| !c.handle(desk, &ptr(*s, 1), 3, OK).inject.is_empty()).count();
        assert_eq!(moved as u32, MAX_POINTER_PER_SECOND - 1);
        assert!(c.controller().is_some());
        // A gap in the stream ends the session.
        assert_eq!(c.handle(desk, &key(S1, 2, A, true), 4, OK).ended.map(|e| e.2), Some(End::OutOfOrder));
        // A key flood ends it.
        c.handle(desk, &enter(S2, vec![]), 2_000, OK);
        let mut ended = None;
        for seq in 1..=MAX_INPUTS_PER_SECOND as u64 + 1 {
            ended = ended.or(c.handle(desk, &key(S2, seq, A, seq % 2 == 1), 2_001, OK).ended);
        }
        assert_eq!(ended.map(|e| e.2), Some(End::Flood));
        assert!(c.pressed().is_empty());
    }

    #[test]
    fn messages_are_bounded() {
        let m = enter(S1, vec![CTRL, Input::Key(0x2A)]);
        assert_eq!(Message::decode(&m.encode()), Some(m.clone()));
        let mut long = m.encode();
        long.push(0);
        assert_eq!(Message::decode(&long), None, "trailing bytes");
        assert_eq!(Message::decode(&enter(S1, vec![A]).encode()), None, "only modifiers are carried");
        let far = Message::Pointer { session: S1, seq: 1, at: Point { screen: 0, x: MAX_SCREEN_PX, y: 0 } };
        assert_eq!(Message::decode(&far.encode()), None);
        assert_eq!(Message::decode(&key(S1, 1, Input::Key(0x1200), true).encode()), None);
        assert_eq!(Message::decode(&vec![0u8; MAX_MESSAGE_BYTES + 1]), None);
    }
}
