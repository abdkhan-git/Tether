//! Flow (F2) in the simulator: devices sign desks (their screen, and links
//! to their neighbours in a row, sometimes stale, sometimes pointing where
//! no one agreed), grant and withdraw `input.control`, turn Flow on and off,
//! answer "allow once", lock. Their users press keys and buttons and move
//! the mouse; the cursor crosses edges (with push-through), jumps by hotkey
//! and goes home; sessions run over a reliable stream and lossy datagrams
//! that a partition or a dropped link cuts; controllers crash; users touch
//! the controlled device. The adversary replays old messages, sends
//! messages in someone else's session, and asks to enter from places no one
//! linked.
//!
//! Judged at every step:
//! - **consent:** nothing is pressed, moved or scrolled on a device unless
//!   Flow is on there and the device's own latest `input.control` grant to
//!   the controller says allowed (or it gave an "allow once" for this
//!   session);
//! - **no up without a down, no stuck keys:** what Tether holds down on each
//!   device always equals what its session pressed, so every end releases
//!   all, and a release is never sent for a key not down;
//! - **one owner:** no device is controlled while its own cursor is away;
//! - **agreed links only:** a session starts only along a link both devices'
//!   own latest desks hold.
//!
//! At the end, after the network heals and every key is let go: nothing is
//! held anywhere, and every controller and controlled device agree on every
//! session.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use tether_core::compute::Capability;
use tether_core::flow::desk::{Arrival, Desk, Edge, EdgeLink, Links, Point, Push, Screen, Side, Span, CORNER_PX};
use tether_core::flow::keys::{Act, Button, Input, Keys};
use tether_core::flow::session::{Controlled, Gate, Inject, Message, Outcome, SessionId, GONE_MS, HEARTBEAT_MS};
use tether_core::{DeviceId, Op, OpKind};

use super::{physical, Device, Report, Rng};

const INPUTS: [Input; 10] = [
    Input::Key(0x1D),
    Input::Key(0x2A),
    Input::Key(0x38),
    Input::Key(0xE05B),
    Input::Key(0x1E),
    Input::Key(0x1F),
    Input::Key(0x20),
    Input::Button(Button::Left),
    Input::Button(Button::Right),
    Input::Key(0x39),
];

/// A session as the controlling device holds it.
struct Out {
    id: SessionId,
    seq: u64,
    ptr: u64,
    sent_hb: u64,
    heard: u64,
    accepted: bool,
}

struct Ctl {
    keys: Keys,
    sessions: BTreeMap<usize, Out>,
    cursor: Point,
    push: Push,
}

pub(crate) struct Flow {
    ids: Vec<DeviceId>,
    now: u64,
    next_id: u64,
    ctl: Vec<Ctl>,
    controlled: Vec<Controlled>,
    locked: Vec<bool>,
    /// What Tether holds down on each device, as its operating system sees it.
    os: Vec<BTreeSet<Input>>,
    /// What is physically held on each device's own keyboard and mouse.
    physical: Vec<BTreeSet<Input>>,
    /// The session each device accepted on an "allow once", if that is how.
    once: Vec<Option<(usize, SessionId)>>,
    stream: BTreeMap<(usize, usize), VecDeque<Message>>,
    dgram: BTreeMap<(usize, usize), Vec<Message>>,
    /// Each device's screen: id (changes when the monitor does) and size.
    screens: Vec<(u32, (u32, u32))>,
    /// Between devices i and i+1: the stretch of i's right edge and of
    /// i+1's left edge that face each other.
    facing: Vec<(Span, Span)>,
    /// Recent stream messages, for replays.
    past: VecDeque<(usize, usize, Message)>,
    /// The first step signs every device's desk and some grants.
    set_up: bool,
    /// Devices partitioned off right now (a controller does not cross to
    /// a device it is not connected to).
    cut_off: Vec<bool>,
    /// "Allow once" answers each device gave: (device, controller) -> good until.
    permits: BTreeMap<(usize, usize), u64>,
    /// When each device last heard from its controller in its session.
    heard: Vec<u64>,
    /// Every session id each device ever accepted.
    accepted_ids: Vec<BTreeSet<SessionId>>,
}

fn session_id(n: u64) -> SessionId {
    let mut b = [0x5A; 16];
    b[..8].copy_from_slice(&n.to_le_bytes());
    SessionId(b)
}

fn random_span(len: u32, rng: &mut Rng) -> Span {
    let room = len - 2 * CORNER_PX;
    let a = rng.below(u64::from(room)) as u32;
    let b = rng.below(u64::from(room)) as u32;
    let (lo, hi) = (a.min(b), a.max(b).max(a.min(b) + 1));
    Span { start: CORNER_PX + lo, end: CORNER_PX + hi.min(room) }
}

impl Flow {
    pub(crate) fn new(devices: &[Device], rng: &mut Rng) -> Flow {
        let n = devices.len();
        let ids: Vec<DeviceId> = devices.iter().map(|d| d.log.me()).collect();
        let screens: Vec<(u32, (u32, u32))> =
            (0..n).map(|_| (0, (800 + rng.below(3000) as u32, 600 + rng.below(1600) as u32))).collect();
        let facing = (0..n.saturating_sub(1))
            .map(|i| (random_span(screens[i].1 .1, rng), random_span(screens[i + 1].1 .1, rng)))
            .collect();
        Flow {
            now: 0,
            next_id: 1,
            ctl: ids
                .iter()
                .enumerate()
                .map(|(i, id)| Ctl {
                    keys: Keys::new(*id),
                    sessions: BTreeMap::new(),
                    cursor: Point { screen: screens[i].0, x: screens[i].1 .0 / 2, y: screens[i].1 .1 / 2 },
                    push: Push::default(),
                })
                .collect(),
            ids,
            controlled: (0..n)
                .map(|_| {
                    let mut c = Controlled::new();
                    c.set_on(rng.chance(0.85));
                    c
                })
                .collect(),
            locked: vec![false; n],
            os: vec![BTreeSet::new(); n],
            physical: vec![BTreeSet::new(); n],
            once: vec![None; n],
            stream: BTreeMap::new(),
            dgram: BTreeMap::new(),
            screens,
            facing,
            past: VecDeque::new(),
            set_up: false,
            cut_off: vec![false; n],
            permits: BTreeMap::new(),
            heard: vec![0; n],
            accepted_ids: vec![BTreeSet::new(); n],
        }
    }

    fn index(&self, id: DeviceId) -> usize {
        self.ids.iter().position(|d| *d == id).expect("a device of the run")
    }

    fn send(&mut self, from: usize, to: usize, m: Message) {
        if self.past.len() >= 64 {
            self.past.pop_front();
        }
        self.past.push_back((from, to, m.clone()));
        self.stream.entry((from, to)).or_default().push_back(m);
    }

    fn datagram(&mut self, from: usize, to: usize, m: Message) {
        self.dgram.entry((from, to)).or_default().push(m);
    }

    /// The desk device `d` would sign now: its screen, and links to its
    /// neighbours (each left out now and then, and now and then one to a
    /// device it does not face, which that device never mirrors).
    fn desk_for(&self, d: usize, rng: &mut Rng) -> Desk {
        let (sid, px) = self.screens[d];
        let n = self.ids.len();
        let mut links = Vec::new();
        if d + 1 < n && rng.chance(0.85) {
            let (mine, theirs) = self.facing[d];
            let from = Side { screen: sid, edge: Edge::Right, span: mine };
            let to = Side { screen: self.screens[d + 1].0, edge: Edge::Left, span: theirs };
            links.push(EdgeLink { from, device: self.ids[d + 1], to });
        }
        if d > 0 && rng.chance(0.85) {
            let (theirs, mine) = self.facing[d - 1];
            let from = Side { screen: sid, edge: Edge::Left, span: mine };
            let to = Side { screen: self.screens[d - 1].0, edge: Edge::Right, span: theirs };
            links.push(EdgeLink { from, device: self.ids[d - 1], to });
        }
        if n > 2 && rng.chance(0.1) {
            let k = (d + 2) % n;
            let span = Span { start: CORNER_PX, end: CORNER_PX + 100 };
            let from = Side { screen: sid, edge: Edge::Top, span };
            let to = Side { screen: self.screens[k].0, edge: Edge::Bottom, span };
            links.push(EdgeLink { from, device: self.ids[k], to });
        }
        Desk { screens: vec![Screen { id: sid, px, mm: (0, 0), scale: 100, primary: true }], links }
    }

    /// Route what the key-state machine decided for one input of controller `c`.
    fn route(&mut self, c: usize, input: Input, acts: Vec<Act>) -> Result<(), String> {
        for act in acts {
            let (dev, down) = match act {
                Act::Pass => continue,
                Act::Press(d) => (d, true),
                Act::Release(d) => (d, false),
            };
            let x = self.index(dev);
            if x == c {
                return Err(format!("{} pressed a key on itself", self.ids[c]));
            }
            let Some(out) = self.ctl[c].sessions.get_mut(&x) else {
                return Err(format!("{} sent a key to {} with no session", self.ids[c], self.ids[x]));
            };
            out.seq += 1;
            let m = Message::Input { session: out.id, seq: out.seq, input, down };
            self.send(c, x, m);
            if !down {
                self.maybe_leave(c, x);
            }
        }
        Ok(())
    }

    /// End controller `c`'s session with `x` once the cursor is elsewhere and
    /// nothing is held there any more.
    fn maybe_leave(&mut self, c: usize, x: usize) {
        let ctl = &self.ctl[c];
        if x == c || ctl.keys.focus() == self.ids[x] || ctl.keys.holds_at(self.ids[x]) {
            return;
        }
        if let Some(out) = self.ctl[c].sessions.remove(&x) {
            self.send(c, x, Message::Leave { session: out.id });
        }
    }

    /// The cursor of controller `c` arrives somewhere.
    fn arrive(&mut self, c: usize, arrival: Arrival, report: &mut Report) -> Result<(), String> {
        let x = self.index(arrival.device);
        let from = self.index(self.ctl[c].keys.focus());
        if x == from {
            return Ok(());
        }
        if x != c && (self.cut_off[x] || self.cut_off[c]) {
            return Ok(()); // not connected: the cursor stays at the edge
        }
        let carried = self.ctl[c].keys.carried_to(arrival.device);
        let Ok(acts) = self.ctl[c].keys.cross(arrival.device) else { return Ok(()) };
        self.ctl[c].cursor = arrival.at;
        self.ctl[c].push.release();
        if x != c {
            let now = self.now;
            if let Some(out) = self.ctl[c].sessions.get_mut(&x) {
                // Still open (a key held there): carry on in it.
                let mut msgs = Vec::new();
                for (input, _) in carried.into_iter().zip(acts) {
                    out.seq += 1;
                    msgs.push(Message::Input { session: out.id, seq: out.seq, input, down: true });
                }
                out.ptr += 1;
                let ptr = Message::Pointer { session: out.id, seq: out.ptr, at: arrival.at };
                for m in msgs {
                    self.send(c, x, m);
                }
                self.datagram(c, x, ptr);
            } else {
                let id = session_id(self.next_id);
                self.next_id += 1;
                self.ctl[c].sessions.insert(x, Out { id, seq: 0, ptr: 0, sent_hb: now, heard: now, accepted: false });
                self.send(c, x, Message::Enter { session: id, at: arrival.at, edge: arrival.edge, carried });
                report.flow_enters += 1;
            }
        }
        self.maybe_leave(c, from);
        Ok(())
    }

    /// A user touched device `d`'s own keyboard or mouse: if it is being
    /// controlled, local input wins.
    fn touch(&mut self, devices: &[Device], d: usize, report: &mut Report) -> Result<(), String> {
        if self.controlled[d].controller().is_some() {
            let out = self.controlled[d].local_input(self.now);
            report.flow_takeovers += 1;
            self.apply(devices, d, None, out, report)?;
        }
        Ok(())
    }

    /// Carry out what the controlled side of `x` decided, judging it.
    fn apply(
        &mut self,
        devices: &[Device],
        x: usize,
        sender: Option<usize>,
        out: Outcome,
        report: &mut Report,
    ) -> Result<(), String> {
        let current = self.controlled[x].controller();
        for inj in &out.inject {
            match inj {
                Inject::Release(i) => {
                    if !self.os[x].remove(i) {
                        return Err(format!("{} released {i:?}, which Tether did not hold down", self.ids[x]));
                    }
                }
                Inject::Press(_) | Inject::Move(_) | Inject::Wheel { .. } => {
                    let Some((by, session)) = current else {
                        return Err(format!("{} injected {inj:?} outside any session", self.ids[x]));
                    };
                    self.consent(devices, x, self.index(by), session)?;
                    if let Inject::Press(i) = inj {
                        self.os[x].insert(*i);
                    }
                    report.flow_injected += 1;
                }
            }
        }
        let held: BTreeSet<Input> = self.controlled[x].pressed().into_iter().collect();
        if held != self.os[x] {
            return Err(format!("{}: Tether holds {:?} down, its session thinks {held:?}", self.ids[x], self.os[x]));
        }
        if let Some((c, _, _)) = out.ended {
            report.flow_ends += 1;
            if current.is_none() && !self.os[x].is_empty() {
                return Err(format!("{}'s session from {c} ended with {:?} still down", self.ids[x], self.os[x]));
            }
        }
        if current.is_none() {
            self.once[x] = None;
        }
        if let Some(reply) = out.reply {
            let to = sender.or(out.ended.map(|(c, _, _)| self.index(c)));
            if let Some(to) = to {
                self.send(x, to, reply);
            }
        }
        Ok(())
    }

    /// Does device `x`'s own latest `input.control` grant to `c` say
    /// allowed, with both active members in its view?
    fn granted(&self, devices: &[Device], x: usize, c: usize) -> bool {
        let log = &devices[x].log;
        let me = self.ids[x];
        log.ops_from(me)
            .iter()
            .rev()
            .find_map(|op| match op.kind {
                OpKind::Grant { to, cap: Capability::InputControl, allowed } if to == self.ids[c] => Some(allowed),
                _ => None,
            })
            .unwrap_or(false)
            && log.trust().is_active(self.ids[c])
            && log.trust().is_active(me)
    }

    /// May `c` drive device `x` in `session` now, judged from what `x`
    /// itself signed and answered?
    fn consent(&self, devices: &[Device], x: usize, c: usize, session: SessionId) -> Result<(), String> {
        let me = self.ids[x];
        let granted = self.granted(devices, x, c);
        let once = self.once[x] == Some((c, session));
        if !self.controlled[x].is_on() {
            return Err(format!("{me} injected input from {} with Flow off", self.ids[c]));
        }
        if !granted && !once {
            return Err(format!("{me} injected input from {} without its consent", self.ids[c]));
        }
        Ok(())
    }

    /// Does a link both devices' own latest desks hold lead from `c` into
    /// `x` at `at` through `edge`? (Read from the signed operations, not
    /// through `Links`.)
    fn agreed(&self, devices: &[Device], x: usize, c: usize, at: Point, edge: Edge) -> bool {
        let log = &devices[x].log;
        let trust = log.trust();
        let latest = |d: usize| {
            log.ops_from(self.ids[d]).iter().rev().filter(|op| trust.accepts(self.ids[d], op.seq)).find_map(|op| {
                match &op.kind {
                    OpKind::Desk(desk) => Some(desk.clone()),
                    _ => None,
                }
            })
        };
        let (Some(mine), Some(theirs)) = (latest(x), latest(c)) else { return false };
        let Some(screen) = mine.screen(at.screen) else { return false };
        let on_edge = match edge {
            Edge::Left => at.x == 0,
            Edge::Right => at.x + 1 == screen.px.0,
            Edge::Top => at.y == 0,
            Edge::Bottom => at.y + 1 == screen.px.1,
        };
        let along = if matches!(edge, Edge::Left | Edge::Right) { at.y } else { at.x };
        on_edge
            && mine.within_limits()
            && theirs.within_limits()
            && trust.is_active(self.ids[c])
            && mine.links.iter().any(|l| {
                l.device == self.ids[c]
                    && l.from.screen == at.screen
                    && l.from.edge == edge
                    && l.from.span.contains(along)
                    && theirs.screen(l.to.screen).is_some()
                    && theirs.links.contains(&EdgeLink { from: l.to, device: self.ids[x], to: l.from })
            })
    }

    /// Deliver one message from `from` to `to`.
    fn deliver(
        &mut self,
        devices: &[Device],
        from: usize,
        to: usize,
        m: Message,
        report: &mut Report,
    ) -> Result<(), String> {
        if devices[to].revoked_after.is_some() {
            return Ok(()); // a compromised device: what it does is not judged
        }
        let session = m.session();
        let as_controlled = self.controlled[to].controller() == Some((self.ids[from], session));
        let as_controller = self.ctl[to].sessions.get(&from).is_some_and(|o| o.id == session);
        let for_controller = matches!(m, Message::Accept { .. } | Message::Refuse { .. })
            || (as_controller && !as_controlled && matches!(m, Message::Leave { .. } | Message::Heartbeat { .. }));
        if for_controller {
            if !as_controller {
                return Ok(());
            }
            let now = self.now;
            match m {
                Message::Accept { .. } | Message::Heartbeat { .. } => {
                    if let Some(o) = self.ctl[to].sessions.get_mut(&from) {
                        o.heard = now;
                        o.accepted |= matches!(m, Message::Accept { .. });
                    }
                }
                // A refusal of a session already accepted answers a stray
                // (replayed) Enter, not this one.
                Message::Refuse { .. } if self.ctl[to].sessions.get(&from).is_some_and(|o| o.accepted) => {}
                Message::Refuse { .. } | Message::Leave { .. } => {
                    report.flow_refused += usize::from(matches!(m, Message::Refuse { .. }));
                    self.lose(to, from);
                }
                _ => {}
            }
            return Ok(());
        }
        let log = &devices[to].log;
        let granted = log.grants().contains(&(self.ids[to], self.ids[from], Capability::InputControl));
        let linked = match &m {
            Message::Enter { at, edge, .. } => {
                Links::agreed(&log.desks()).arrives(self.ids[from], self.ids[to], *at, *edge)
            }
            _ => false,
        };
        let gate = Gate { granted, linked, away: self.ctl[to].keys.focus() != self.ids[to], locked: self.locked[to] };
        let before = self.controlled[to].controller();
        let out = self.controlled[to].handle(self.ids[from], &m, self.now, gate);
        let now = self.now;
        if as_controlled && out.ended.is_none() {
            self.heard[to] = now;
        }
        if let (Some((by, s)), Message::Enter { at, edge, .. }) = (out.accepted, &m) {
            report.flow_accepted += 1;
            let c = self.index(by);
            let me = self.ids[to];
            if !self.agreed(devices, to, c, *at, *edge) {
                return Err(format!("{me} accepted {by} along a link they do not both hold"));
            }
            if !self.accepted_ids[to].insert(s) {
                return Err(format!("{me} accepted session {s:?} a second time (a replay)"));
            }
            if let Some((old, _)) = before.filter(|(old, _)| *old != by) {
                if now <= self.heard[to] + GONE_MS {
                    return Err(format!("{me} let {by} take over while {old} still controlled it"));
                }
            }
            // Consent, from what this device itself signed or answered.
            let once = if self.granted(devices, to, c) {
                None
            } else if self.permits.get(&(to, c)).is_some_and(|until| now <= *until) {
                self.permits.remove(&(to, c));
                Some((c, s))
            } else {
                return Err(format!("{me} accepted {by} with no grant and no \"allow once\""));
            };
            self.once[to] = once;
            self.heard[to] = now;
        }
        self.apply(devices, to, Some(from), out, report)
    }

    /// Controller `c` gives up its session with `x` (refused, left, silent).
    fn lose(&mut self, c: usize, x: usize) {
        self.ctl[c].sessions.remove(&x);
        let was = self.ctl[c].keys.focus();
        self.ctl[c].keys.lost(self.ids[x]);
        if was != self.ctl[c].keys.focus() {
            let (sid, (w, h)) = self.screens[c];
            self.ctl[c].cursor = Point { screen: sid, x: w / 2, y: h / 2 };
        }
    }

    /// What happens on its own as time passes: heartbeats, silence, ticks.
    fn tick(&mut self, devices: &[Device], report: &mut Report) -> Result<(), String> {
        let now = self.now;
        for c in 0..self.ids.len() {
            let gone: Vec<usize> =
                self.ctl[c].sessions.iter().filter(|(_, o)| now > o.heard + GONE_MS).map(|(x, _)| *x).collect();
            for x in gone {
                report.flow_silent += 1;
                self.lose(c, x);
            }
            let mut beats = Vec::new();
            for (x, o) in self.ctl[c].sessions.iter_mut() {
                if o.sent_hb + HEARTBEAT_MS <= now {
                    o.sent_hb = now;
                    beats.push((*x, Message::Heartbeat { session: o.id }));
                }
            }
            for (x, m) in beats {
                self.datagram(c, x, m);
            }
        }
        for x in 0..self.ids.len() {
            if devices[x].revoked_after.is_none() {
                let out = self.controlled[x].tick(now);
                self.apply(devices, x, None, out, report)?;
            }
        }
        Ok(())
    }

    /// Deliver what is queued between `a` and `b`, the datagrams lossy unless `perfect`.
    fn flush(
        &mut self,
        devices: &[Device],
        a: usize,
        b: usize,
        perfect: bool,
        rng: &mut Rng,
        report: &mut Report,
    ) -> Result<(), String> {
        if devices[a].partitioned || devices[b].partitioned {
            return self.cut(devices, a, b, report);
        }
        for (from, to) in [(a, b), (b, a)] {
            let mut grams = self.dgram.remove(&(from, to)).unwrap_or_default();
            if !perfect {
                for i in (1..grams.len()).rev() {
                    grams.swap(i, rng.below(i as u64 + 1) as usize);
                }
                grams.retain(|_| rng.chance(0.9));
            }
            let take = if perfect { usize::MAX } else { 1 + rng.below(6) as usize };
            for _ in 0..take {
                let Some(m) = self.stream.get_mut(&(from, to)).and_then(VecDeque::pop_front) else { break };
                self.deliver(devices, from, to, m, report)?;
            }
            for m in grams {
                self.deliver(devices, from, to, m, report)?;
            }
        }
        Ok(())
    }

    /// The connection between `a` and `b` drops: whatever was on the way is
    /// lost, and so are the sessions it carried, on both sides.
    fn cut(&mut self, devices: &[Device], a: usize, b: usize, report: &mut Report) -> Result<(), String> {
        for key in [(a, b), (b, a)] {
            self.stream.remove(&key);
            self.dgram.remove(&key);
        }
        for (c, x) in [(a, b), (b, a)] {
            if self.ctl[c].sessions.contains_key(&x) {
                self.lose(c, x);
            }
            if devices[x].revoked_after.is_none() {
                let out = self.controlled[x].disconnected(self.ids[c]);
                self.apply(devices, x, None, out, report)?;
            }
        }
        Ok(())
    }

    /// One micro-step of user and network activity.
    fn micro(&mut self, devices: &[Device], report: &mut Report, rng: &mut Rng) -> Result<(), String> {
        let n = self.ids.len();
        let mut d = rng.below(n as u64) as usize;
        // Someone driving a device from another keyboard is at that keyboard:
        // the controlled device itself is touched only now and then.
        if let Some((by, _)) = self.controlled[d].controller().filter(|_| rng.chance(0.95)) {
            d = self.index(by);
        }
        match rng.below(17) {
            // A key or button on device d's own keyboard or mouse.
            0..=3 => {
                self.touch(devices, d, report)?;
                // Let go of something held more often than not; otherwise press
                // a key (a key already down repeats).
                let held: Vec<Input> = self.physical[d].iter().copied().collect();
                let (input, down) = if !held.is_empty() && rng.chance(0.6) {
                    (held[rng.below(held.len() as u64) as usize], false)
                } else {
                    (INPUTS[rng.below(INPUTS.len() as u64) as usize], true)
                };
                let acts = if down {
                    self.physical[d].insert(input);
                    self.ctl[d].keys.down(input)
                } else {
                    self.physical[d].remove(&input);
                    self.ctl[d].keys.up(input)
                };
                self.route(d, input, acts)?;
            }
            // The mouse moves.
            4..=6 => {
                self.touch(devices, d, report)?;
                self.mouse(devices, d, report, rng)?;
            }
            // A hotkey: home, or the next device along a link.
            7 => {
                self.touch(devices, d, report)?;
                let focus = self.ctl[d].keys.focus();
                let target = if rng.chance(0.3) {
                    let (sid, (w, h)) = self.screens[d];
                    Some(Arrival {
                        device: self.ids[d],
                        at: Point { screen: sid, x: w / 2, y: h / 2 },
                        edge: Edge::Left,
                    })
                } else {
                    let links = Links::agreed(&devices[d].log.desks());
                    let to = links.neighbours(focus);
                    (!to.is_empty()).then(|| to[rng.below(to.len() as u64) as usize]).and_then(|t| links.jump(focus, t))
                };
                if let Some(a) = target {
                    self.arrive(d, a, report)?;
                }
            }
            // Two neighbours cross towards each other at the same moment.
            8 => {
                let e = d + 1;
                if e < n && self.ctl[d].keys.focus() == self.ids[d] && self.ctl[e].keys.focus() == self.ids[e] {
                    self.touch(devices, d, report)?;
                    self.touch(devices, e, report)?;
                    let there = Links::agreed(&devices[d].log.desks()).jump(self.ids[d], self.ids[e]);
                    let back = Links::agreed(&devices[e].log.desks()).jump(self.ids[e], self.ids[d]);
                    if let (Some(there), Some(back)) = (there, back) {
                        self.arrive(d, there, report)?;
                        self.arrive(e, back, report)?;
                        report.flow_races += 1;
                    }
                }
            }
            9..=11 => {
                let e = (d + 1 + rng.below(n as u64 - 1) as usize) % n;
                self.flush(devices, d, e, false, rng, report)?;
            }
            // A second user tries to take over a device someone else is driving.
            12 => {
                let held: Vec<usize> = (0..n).filter(|x| self.controlled[*x].controller().is_some()).collect();
                let Some(&d) = held.get(rng.below(held.len().max(1) as u64) as usize) else { return Ok(()) };
                let (by, _) = self.controlled[d].controller().expect("controlled");
                let e = if d + 1 < n && self.ids[d + 1] != by {
                    d + 1
                } else if d > 0 && self.ids[d - 1] != by {
                    d - 1
                } else {
                    return Ok(());
                };
                if self.ctl[e].keys.focus() == self.ids[e] {
                    self.touch(devices, e, report)?;
                    if let Some(arrival) = Links::agreed(&devices[e].log.desks()).jump(self.ids[e], self.ids[d]) {
                        self.arrive(e, arrival, report)?;
                        report.flow_contests += 1;
                    }
                }
            }
            13 => {
                let e = (d + 1 + rng.below(n as u64 - 1) as usize) % n;
                self.cut(devices, d, e, report)?;
            }
            // The controlling daemon crashes and restarts: its sessions and
            // keys are forgotten (and nothing was pressed on itself).
            14 if rng.chance(0.01) => {
                let (sid, (w, h)) = self.screens[d];
                self.ctl[d] = Ctl {
                    keys: Keys::new(self.ids[d]),
                    sessions: BTreeMap::new(),
                    cursor: Point { screen: sid, x: w / 2, y: h / 2 },
                    push: Push::default(),
                };
                self.physical[d].clear();
                for e in 0..n {
                    if e != d {
                        self.stream.remove(&(d, e));
                        self.dgram.remove(&(d, e));
                    }
                }
                report.flow_crashes += 1;
            }
            15 | 16 => self.adversary(devices, report, rng)?,
            _ => {}
        }
        Ok(())
    }

    fn mouse(&mut self, devices: &[Device], d: usize, report: &mut Report, rng: &mut Rng) -> Result<(), String> {
        let focus = self.ctl[d].keys.focus();
        let f = self.index(focus);
        let (sid, (w, h)) = self.screens[f];
        // Mostly small movements; often straight at the left or right edge.
        let aim = if f == d { 0.4 } else { 0.08 }; // once there, people stay a while
        let (dx, dy) = if rng.chance(aim) {
            let towards = if rng.chance(0.5) { -i64::from(w) } else { i64::from(w) };
            (towards, rng.below(401) as i64 - 200)
        } else {
            (rng.below(401) as i64 - 200, rng.below(401) as i64 - 200)
        };
        let cur = self.ctl[d].cursor;
        let (nx, ny) = (i64::from(cur.x.min(w - 1)) + dx, i64::from(cur.y.min(h - 1)) + dy);
        let (x, y) = (nx.clamp(0, i64::from(w) - 1) as u32, ny.clamp(0, i64::from(h) - 1) as u32);
        let at = Point { screen: sid, x, y };
        self.ctl[d].cursor = at;
        let over = [
            (Edge::Left, -nx),
            (Edge::Right, nx - (i64::from(w) - 1)),
            (Edge::Top, -ny),
            (Edge::Bottom, ny - (i64::from(h) - 1)),
        ]
        .into_iter()
        .filter(|(_, o)| *o > 0)
        .max_by_key(|(_, o)| *o);
        let now = self.now;
        if let Some((edge, into)) = over {
            if self.ctl[d].push.press(edge, into as u32, now) {
                let links = Links::agreed(&devices[d].log.desks());
                if let Some(a) = links.cross(focus, at, edge) {
                    return self.arrive(d, a, report);
                }
            }
        } else {
            self.ctl[d].push.release();
        }
        if f != d {
            let Some(out) = self.ctl[d].sessions.get_mut(&f) else {
                return Err(format!("{}'s cursor is on {focus} with no session", self.ids[d]));
            };
            out.ptr += 1;
            let m = Message::Pointer { session: out.id, seq: out.ptr, at };
            self.datagram(d, f, m);
        }
        Ok(())
    }

    fn adversary(&mut self, devices: &[Device], report: &mut Report, rng: &mut Rng) -> Result<(), String> {
        let n = self.ids.len();
        let x = rng.below(n as u64) as usize;
        let e = (x + 1 + rng.below(n as u64 - 1) as usize) % n;
        report.flow_attacks += 1;
        match rng.below(4) {
            // Replay a message sent earlier, from its sender, now.
            0 => {
                if self.past.is_empty() {
                    return Ok(());
                }
                let (from, to, m) = self.past[rng.below(self.past.len() as u64) as usize].clone();
                self.deliver(devices, from, to, m, report)
            }
            // Type into someone else's session on x.
            1 => {
                let Some((by, session)) = self.controlled[x].controller() else { return Ok(()) };
                if by == self.ids[e] {
                    return Ok(());
                }
                let input = INPUTS[rng.below(INPUTS.len() as u64) as usize];
                let m = Message::Input { session, seq: 1 + rng.below(8), input, down: rng.chance(0.5) };
                self.deliver(devices, e, x, m, report)
            }
            // A controller that misbehaves in its own session (a compromised
            // device holding a grant): key-ups for keys it never pressed.
            2 => {
                let Some((by, session)) = self.controlled[x].controller() else { return Ok(()) };
                let c = self.index(by);
                let Some(out) = self.ctl[c].sessions.get_mut(&x).filter(|o| o.id == session) else { return Ok(()) };
                out.seq += 1;
                let input = INPUTS[rng.below(INPUTS.len() as u64) as usize];
                let m = Message::Input { session, seq: out.seq, input, down: false };
                self.deliver(devices, c, x, m, report)
            }
            // Ask to enter x from anywhere at all.
            _ => {
                let (sid, (w, h)) = self.screens[x];
                let edge = [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom][rng.below(4) as usize];
                let at = match edge {
                    Edge::Left => Point { screen: sid, x: 0, y: rng.below(u64::from(h)) as u32 },
                    Edge::Right => Point { screen: sid, x: w - 1, y: rng.below(u64::from(h)) as u32 },
                    Edge::Top => Point { screen: sid, x: rng.below(u64::from(w)) as u32, y: 0 },
                    Edge::Bottom => Point { screen: sid, x: rng.below(u64::from(w)) as u32, y: h - 1 },
                };
                let session = session_id(1 << 40 | self.next_id);
                self.next_id += 1;
                let m = Message::Enter { session, at, edge, carried: vec![Input::Key(0x1D)] };
                self.deliver(devices, e, x, m, report)?;
                // Whatever came of it, the sender walks away (a Leave).
                self.deliver(devices, e, x, Message::Leave { session }, report)
            }
        }
    }

    fn one_owner(&self, devices: &[Device]) -> Result<(), String> {
        for x in 0..self.ids.len() {
            if devices[x].revoked_after.is_none()
                && self.controlled[x].controller().is_some()
                && self.ctl[x].keys.focus() != self.ids[x]
            {
                return Err(format!(
                    "{} is controlled while its own cursor is on {}",
                    self.ids[x],
                    self.ctl[x].keys.focus()
                ));
            }
        }
        Ok(())
    }
}

fn sign(d: &mut Device, kind: OpKind, t: u64, marks: &mut Vec<Op>) {
    marks.push(d.log.append_local(kind, t).expect("within limits"));
    d.created = d.log.ops_from(d.log.me()).len() as u64;
}

/// One Flow step: perhaps a change on one device (a desk, a grant, the
/// switch, an "allow once", the lock), then a burst of activity.
pub(crate) fn step(
    devices: &mut [Device],
    flow: &mut Flow,
    marks: &mut Vec<Op>,
    report: &mut Report,
    now: u64,
    rng: &mut Rng,
) -> Result<(), String> {
    let n = devices.len();
    let d = rng.below(n as u64) as usize;
    let honest = devices[d].revoked_after.is_none();
    let t = physical(now, devices[d].skew_ms);
    if !flow.set_up {
        // The users have set Flow up: every device signs its desk and gives a
        // few grants.
        flow.set_up = true;
        let honest_ones: Vec<usize> = (0..n).filter(|e| devices[*e].revoked_after.is_none()).collect();
        for e in honest_ones {
            let t = physical(now, devices[e].skew_ms);
            let desk = flow.desk_for(e, rng);
            sign(&mut devices[e], OpKind::Desk(desk), t, marks);
            for k in (0..n).filter(|k| *k != e && rng.chance(0.85)) {
                let to = flow.ids[k];
                sign(&mut devices[e], OpKind::Grant { to, cap: Capability::InputControl, allowed: true }, t, marks);
            }
        }
    }
    match rng.below(14) {
        0 | 1 if honest => {
            if rng.chance(0.1) {
                flow.screens[d].0 += 1; // the monitor changed
            }
            if rng.chance(0.1) && d + 1 < n {
                flow.facing[d] = (random_span(flow.screens[d].1 .1, rng), random_span(flow.screens[d + 1].1 .1, rng));
            }
            let desk = flow.desk_for(d, rng);
            sign(&mut devices[d], OpKind::Desk(desk), t, marks);
            report.flow_desks += 1;
        }
        2 | 3 if honest => {
            let to = flow.ids[(d + 1 + rng.below(n as u64 - 1) as usize) % n];
            let allowed = rng.chance(0.7);
            sign(&mut devices[d], OpKind::Grant { to, cap: Capability::InputControl, allowed }, t, marks);
            report.flow_grants += 1;
        }
        // The user withdraws the grant of the device controlling this one, mid-session.
        7 | 8 => {
            let held: Vec<usize> = (0..n)
                .filter(|x| devices[*x].revoked_after.is_none() && flow.controlled[*x].controller().is_some())
                .collect();
            if let Some(&x) = held.get(rng.below(held.len().max(1) as u64) as usize) {
                let (to, _) = flow.controlled[x].controller().expect("controlled");
                let t = physical(now, devices[x].skew_ms);
                sign(&mut devices[x], OpKind::Grant { to, cap: Capability::InputControl, allowed: false }, t, marks);
                report.flow_withdrawn += 1;
            }
        }
        4 if honest => {
            let on = rng.chance(0.9);
            let out = flow.controlled[d].set_on(on);
            flow.apply(devices, d, None, out, report)?;
        }
        5 if honest => {
            let from = flow.ids[(d + 1 + rng.below(n as u64 - 1) as usize) % n];
            flow.controlled[d].allow_once(from, flow.now);
            flow.permits.insert((d, flow.index(from)), flow.now + tether_core::flow::session::PROMPT_MS);
        }
        6 if honest && rng.chance(0.15) => {
            if rng.chance(0.5) {
                // Ctrl+Alt+Pause.
                let out = flow.controlled[d].stop();
                flow.apply(devices, d, None, out, report)?;
            } else {
                flow.locked[d] = !flow.locked[d];
            }
        }
        _ => {}
    }
    burst(devices, flow, report, rng)
}

/// A burst of activity: user input, the network, time passing.
fn burst(devices: &[Device], flow: &mut Flow, report: &mut Report, rng: &mut Rng) -> Result<(), String> {
    let n = devices.len();
    for _ in 0..(4 + rng.below(24)) {
        flow.now += 1 + rng.below(20);
        for (x, d) in devices.iter().enumerate() {
            flow.cut_off[x] = d.partitioned;
        }
        flow.micro(devices, report, rng)?;
        for a in 0..n {
            for b in a + 1..n {
                if rng.chance(0.5) {
                    flow.flush(devices, a, b, false, rng, report)?;
                }
            }
        }
        flow.tick(devices, report)?;
        flow.one_owner(devices)?;
    }
    Ok(())
}

/// After the network heals: every key is let go, everything is delivered,
/// and the controllers agree with the controlled devices; then every
/// controller goes home, and nothing may be held anywhere.
pub(crate) fn converge(devices: &[Device], flow: &mut Flow, report: &mut Report, rng: &mut Rng) -> Result<(), String> {
    let n = flow.ids.len();
    flow.cut_off = vec![false; n];
    let settle = |flow: &mut Flow, report: &mut Report, rng: &mut Rng| -> Result<(), String> {
        for _ in 0..40 {
            flow.now += 10;
            for a in 0..n {
                for b in a + 1..n {
                    flow.flush(devices, a, b, true, rng, report)?;
                }
            }
            flow.tick(devices, report)?;
            flow.one_owner(devices)?;
        }
        Ok(())
    };
    for d in 0..n {
        let held: Vec<Input> = flow.physical[d].iter().copied().collect();
        for input in held {
            flow.physical[d].remove(&input);
            let acts = flow.ctl[d].keys.up(input);
            flow.route(d, input, acts)?;
        }
    }
    settle(flow, report, rng)?;
    for x in 0..n {
        if devices[x].revoked_after.is_some() {
            continue;
        }
        if !flow.os[x].is_empty() {
            return Err(format!("{} holds {:?} down after every key was let go", flow.ids[x], flow.os[x]));
        }
        if let Some((by, session)) = flow.controlled[x].controller() {
            let c = flow.index(by);
            let agrees = flow.ctl[c].sessions.get(&x).is_some_and(|o| o.id == session)
                && flow.ctl[c].keys.focus() == flow.ids[x];
            if !agrees && devices[c].revoked_after.is_none() {
                return Err(format!("{} thinks {by} controls it; {by} disagrees", flow.ids[x]));
            }
        }
    }
    for c in 0..n {
        if devices[c].revoked_after.is_some() {
            continue;
        }
        for (x, o) in &flow.ctl[c].sessions {
            if devices[*x].revoked_after.is_none() && flow.controlled[*x].controller() != Some((flow.ids[c], o.id)) {
                return Err(format!("{} thinks it controls {}; {} disagrees", flow.ids[c], flow.ids[*x], flow.ids[*x]));
            }
        }
    }
    // Everyone goes home.
    for c in 0..n {
        let home = flow.ids[c];
        let (sid, (w, h)) = flow.screens[c];
        flow.arrive(
            c,
            Arrival { device: home, at: Point { screen: sid, x: w / 2, y: h / 2 }, edge: Edge::Left },
            report,
        )?;
    }
    settle(flow, report, rng)
}

/// At the end: no session left, nothing held anywhere.
pub(crate) fn check(devices: &[Device], flow: &Flow) -> Option<String> {
    for x in 0..flow.ids.len() {
        if devices[x].revoked_after.is_some() {
            continue;
        }
        if !flow.os[x].is_empty() {
            return Some(format!("{} ends the run with {:?} held down", flow.ids[x], flow.os[x]));
        }
        if let Some((by, _)) = flow.controlled[x].controller() {
            if devices[flow.index(by)].revoked_after.is_none() {
                return Some(format!("{} is still controlled by {by} after everyone went home", flow.ids[x]));
            }
        }
    }
    None
}
