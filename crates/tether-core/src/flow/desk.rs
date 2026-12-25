//! The desk: every device's screens, and where each device placed its
//! neighbours. Pure geometry.
//!
//! Each device signs its own [`Desk`] (the latest per author counts): its
//! screens, and links from stretches of its screen edges to stretches of
//! other devices' screen edges. A link is in force only when the other
//! device's desk holds its mirror image, so a device cannot send your cursor
//! anywhere you did not place it, and a layout that names a screen which is
//! gone links nothing.
//!
//! Spans are pixels along an edge; the app computes them from the screens'
//! physical sizes as they stand on the desk, so mapping one span onto the
//! other proportionally lines screens up the way they really stand.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::DeviceId;

pub const MAX_SCREENS: usize = 16;
pub const MAX_LINKS: usize = 64;
/// Corners never cross: no span comes closer than this to either end of an
/// edge, so Windows' corner targets keep working.
pub const CORNER_PX: u32 = 24;
pub const MAX_SCREEN_PX: u32 = 32_768;
pub const MAX_SCREEN_MM: u32 = 10_000;
/// Display scaling, in percent.
pub const MIN_SCALE: u16 = 50;
pub const MAX_SCALE: u16 = 500;
/// Push-through: keep moving into a shared edge this far, or this long, to cross.
pub const PUSH_PX: u32 = 30;
pub const PUSH_MS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Edge {
    Left,
    Right,
    Top,
    Bottom,
}

impl Edge {
    pub fn opposite(self) -> Edge {
        match self {
            Edge::Left => Edge::Right,
            Edge::Right => Edge::Left,
            Edge::Top => Edge::Bottom,
            Edge::Bottom => Edge::Top,
        }
    }

    /// Does the edge run up and down (so a position along it is a `y`)?
    fn upright(self) -> bool {
        matches!(self, Edge::Left | Edge::Right)
    }
}

/// One monitor of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Screen {
    pub id: u32,
    /// Size in pixels.
    pub px: (u32, u32),
    /// Physical size as the monitor reports it; `(0, 0)` when unknown.
    pub mm: (u32, u32),
    /// Display scaling in percent (100, 125, 150 ...).
    pub scale: u16,
    pub primary: bool,
}

impl Screen {
    pub fn within_limits(&self) -> bool {
        let px_ok = |v: u32| (1..=MAX_SCREEN_PX).contains(&v);
        px_ok(self.px.0)
            && px_ok(self.px.1)
            && self.mm.0 <= MAX_SCREEN_MM
            && self.mm.1 <= MAX_SCREEN_MM
            && (MIN_SCALE..=MAX_SCALE).contains(&self.scale)
    }

    /// Length of an edge in pixels.
    pub fn edge_len(&self, edge: Edge) -> u32 {
        if edge.upright() {
            self.px.1
        } else {
            self.px.0
        }
    }

    /// Physical size in micrometres: as reported, or from the scaling at
    /// 96 dots per inch when the monitor reports nothing usable.
    pub fn size_um(&self) -> (u64, u64) {
        if self.mm.0 > 0 && self.mm.1 > 0 {
            (u64::from(self.mm.0) * 1000, u64::from(self.mm.1) * 1000)
        } else {
            let um = |px: u32| u64::from(px) * 25_400 * 100 / (96 * u64::from(self.scale));
            (um(self.px.0).max(1), um(self.px.1).max(1))
        }
    }

    /// Is this point on the screen?
    pub fn contains(&self, x: u32, y: u32) -> bool {
        x < self.px.0 && y < self.px.1
    }
}

/// A stretch of an edge, in pixels along it: `start..end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, p: u32) -> bool {
        (self.start..self.end).contains(&p)
    }

    /// Clear of both corners of an edge this long.
    fn fits(&self, edge_len: u32) -> bool {
        self.start < self.end && self.start >= CORNER_PX && self.end <= edge_len.saturating_sub(CORNER_PX)
    }

    fn overlaps(&self, other: &Span) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// One side of a link: a stretch of one edge of one screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Side {
    pub screen: u32,
    pub edge: Edge,
    pub span: Span,
}

/// Leaving this device's `from` leads to `to` on `device`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EdgeLink {
    pub from: Side,
    pub device: DeviceId,
    pub to: Side,
}

/// A device's screens and where it placed its neighbours.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Desk {
    pub screens: Vec<Screen>,
    pub links: Vec<EdgeLink>,
}

impl Desk {
    /// Bounded and consistent on its own: screens within limits with unique
    /// ids; every link leaves an existing screen, clear of its corners, into
    /// the opposite edge on the other side, and no two links share a stretch
    /// of one edge. (Whether the far side exists is for [`Links`] to judge.)
    pub fn within_limits(&self) -> bool {
        if self.screens.len() > MAX_SCREENS || self.links.len() > MAX_LINKS {
            return false;
        }
        let mut ids = std::collections::BTreeSet::new();
        if !self.screens.iter().all(|s| s.within_limits() && ids.insert(s.id)) {
            return false;
        }
        for (i, l) in self.links.iter().enumerate() {
            let Some(screen) = self.screen(l.from.screen) else { return false };
            let far_ok = l.to.span.start < l.to.span.end && l.to.span.end <= MAX_SCREEN_PX;
            if !l.from.span.fits(screen.edge_len(l.from.edge)) || l.to.edge != l.from.edge.opposite() || !far_ok {
                return false;
            }
            let clash = self.links[..i].iter().any(|m| {
                m.from.screen == l.from.screen && m.from.edge == l.from.edge && m.from.span.overlaps(&l.from.span)
            });
            if clash {
                return false;
            }
        }
        true
    }

    pub fn screen(&self, id: u32) -> Option<&Screen> {
        self.screens.iter().find(|s| s.id == id)
    }
}

/// Where a crossing lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub screen: u32,
    pub x: u32,
    pub y: u32,
}

/// A crossing: the device, the point on its screen, and the edge it enters by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arrival {
    pub device: DeviceId,
    pub at: Point,
    pub edge: Edge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Leg {
    from: Span,
    device: DeviceId,
    to: Side,
    /// Size of the screen it lands on.
    to_px: (u32, u32),
}

/// The links both sides agree on, from every device's latest desk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links {
    legs: BTreeMap<(DeviceId, u32, Edge), Vec<Leg>>,
    /// Every screen of every desk within limits: its size.
    screens: BTreeMap<(DeviceId, u32), (u32, u32)>,
}

impl Links {
    /// A link from `a` counts only if its target device's desk holds the
    /// exact mirror image, both desks are within limits, and it does not
    /// lead back to `a` itself.
    pub fn agreed(desks: &BTreeMap<DeviceId, Desk>) -> Links {
        let mut legs: BTreeMap<(DeviceId, u32, Edge), Vec<Leg>> = BTreeMap::new();
        let mut screens = BTreeMap::new();
        for (&a, desk) in desks {
            if !desk.within_limits() {
                continue;
            }
            for s in &desk.screens {
                screens.insert((a, s.id), s.px);
            }
            for l in &desk.links {
                if l.device == a {
                    continue;
                }
                let Some(other) = desks.get(&l.device).filter(|d| d.within_limits()) else { continue };
                let mirror = EdgeLink { from: l.to, device: a, to: l.from };
                let Some(target) = other.screen(l.to.screen) else { continue };
                if other.links.contains(&mirror) {
                    legs.entry((a, l.from.screen, l.from.edge)).or_default().push(Leg {
                        from: l.from.span,
                        device: l.device,
                        to: l.to,
                        to_px: target.px,
                    });
                }
            }
        }
        Links { legs, screens }
    }

    /// Leaving `me`'s screen at `at` through `edge`: where it lands, if a
    /// link agreed by both sides covers that point.
    pub fn cross(&self, me: DeviceId, at: Point, edge: Edge) -> Option<Arrival> {
        let along = if edge.upright() { at.y } else { at.x };
        let leg = self.legs.get(&(me, at.screen, edge))?.iter().find(|l| l.from.contains(along))?;
        let p = map(along, leg.from, leg.to.span);
        let (w, h) = leg.to_px;
        let (x, y) = match leg.to.edge {
            Edge::Left => (0, p),
            Edge::Right => (w - 1, p),
            Edge::Top => (p, 0),
            Edge::Bottom => (p, h - 1),
        };
        Some(Arrival { device: leg.device, at: Point { screen: leg.to.screen, x, y }, edge: leg.to.edge })
    }

    /// Would arriving on `me` from `from` at `at` through `edge` follow a
    /// link both sides agree on? (The controlled device's own check.)
    pub fn arrives(&self, from: DeviceId, me: DeviceId, at: Point, edge: Edge) -> bool {
        let Some(&(w, h)) = self.screens.get(&(me, at.screen)) else { return false };
        let on_edge = match edge {
            Edge::Left => at.x == 0 && at.y < h,
            Edge::Right => at.x + 1 == w && at.y < h,
            Edge::Top => at.y == 0 && at.x < w,
            Edge::Bottom => at.y + 1 == h && at.x < w,
        };
        let along = if edge.upright() { at.y } else { at.x };
        on_edge
            && self
                .legs
                .get(&(me, at.screen, edge))
                .is_some_and(|legs| legs.iter().any(|l| l.device == from && l.from.contains(along)))
    }

    /// The jump the hotkeys make: the middle of the first agreed link from
    /// `me` to `to`.
    pub fn jump(&self, me: DeviceId, to: DeviceId) -> Option<Arrival> {
        self.legs.iter().filter(|((d, _, _), _)| *d == me).find_map(|((_, screen, edge), legs)| {
            let l = legs.iter().find(|l| l.device == to)?;
            let mid = l.from.start + l.from.len() / 2;
            let at = if edge.upright() {
                Point { screen: *screen, x: 0, y: mid }
            } else {
                Point { screen: *screen, x: mid, y: 0 }
            };
            self.cross(me, at, *edge)
        })
    }

    /// The devices `me` can reach.
    pub fn neighbours(&self, me: DeviceId) -> Vec<DeviceId> {
        let mut out: Vec<DeviceId> = self
            .legs
            .iter()
            .filter(|((d, _, _), _)| *d == me)
            .flat_map(|(_, legs)| legs.iter().map(|l| l.device))
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// A point on one span, mapped proportionally onto another (the middle of
/// its pixel onto the pixel holding that position). Always inside `to`.
pub fn map(p: u32, from: Span, to: Span) -> u32 {
    let offset = u64::from(p.clamp(from.start, from.end - 1) - from.start);
    let q = (2 * offset + 1) * u64::from(to.len()) / (2 * u64::from(from.len()));
    to.start + q as u32
}

/// Push-through at a shared edge: the cursor crosses only after it keeps
/// moving into the edge for [`PUSH_PX`] or [`PUSH_MS`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Push {
    pushing: Option<(Edge, u64, u32)>,
}

impl Push {
    /// Movement of `into` pixels against `edge` at `now_ms` (the cursor is
    /// held at the edge). True when it should cross.
    pub fn press(&mut self, edge: Edge, into: u32, now_ms: u64) -> bool {
        let (since, pushed) = match self.pushing {
            Some((e, since, pushed)) if e == edge => (since, pushed.saturating_add(into)),
            _ => (now_ms, into),
        };
        self.pushing = Some((edge, since, pushed));
        let cross = pushed >= PUSH_PX || now_ms.saturating_sub(since) >= PUSH_MS;
        if cross {
            self.pushing = None;
        }
        cross
    }

    /// The cursor moved away from the edge.
    pub fn release(&mut self) {
        self.pushing = None;
    }
}

/// Windows' pointer speed (the slider, 1 to 20, 10 the default) as a
/// multiplier in 32nds, with "Enhance pointer precision" off. The
/// acceleration curve is tuned on the two machines (milestone 5).
const SPEED_32NDS: [u64; 20] = [1, 2, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112];

/// Turns raw mouse counts into movement on another device's screen, so that
/// moving the mouse a centimetre moves the cursor the same distance on every
/// screen: the controlling device's own speed applies, scaled by how dense
/// the target screen's pixels are against the home screen's. Keeps the
/// fractions, so slow movement is never lost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mover {
    rem: (i128, i128),
}

const FRAC: i128 = 1 << 16;

impl Mover {
    pub fn step(&mut self, counts: (i32, i32), speed: u8, home: &Screen, target: &Screen) -> (i64, i64) {
        let mult = i128::from(SPEED_32NDS[usize::from(speed.clamp(1, 20)) - 1]);
        let (hu, tu) = (home.size_um(), target.size_um());
        let axis = |c: i32, home_px: u32, home_um: u64, target_px: u32, target_um: u64, rem: &mut i128| {
            // Home pixels (in 1/65536ths), then target pixels for the same distance.
            let home_frac = i128::from(c) * mult * FRAC / 32;
            let total = home_frac * i128::from(target_px) * i128::from(home_um)
                / (i128::from(target_um) * i128::from(home_px))
                + *rem;
            let whole = total.div_euclid(FRAC);
            *rem = total.rem_euclid(FRAC);
            whole as i64
        };
        let dx = axis(counts.0, home.px.0, hu.0, target.px.0, tu.0, &mut self.rem.0);
        let dy = axis(counts.1, home.px.1, hu.1, target.px.1, tu.1, &mut self.rem.1);
        (dx, dy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;
    use proptest::prelude::*;

    fn screen(id: u32, w: u32, h: u32, mm: (u32, u32)) -> Screen {
        Screen { id, px: (w, h), mm, scale: 100, primary: id == 0 }
    }

    fn ids() -> (DeviceId, DeviceId, DeviceId) {
        (DeviceKey::for_test(1).id(), DeviceKey::for_test(2).id(), DeviceKey::for_test(3).id())
    }

    /// A 27" desktop (2560x1440) with a 14" laptop (1920x1200) to its right,
    /// lined up along the laptop's full height.
    fn pair(a: DeviceId, b: DeviceId) -> BTreeMap<DeviceId, Desk> {
        let a_side = Side { screen: 0, edge: Edge::Right, span: Span { start: 300, end: 1100 } };
        let b_side = Side { screen: 0, edge: Edge::Left, span: Span { start: 24, end: 1176 } };
        let da = Desk {
            screens: vec![screen(0, 2560, 1440, (597, 336))],
            links: vec![EdgeLink { from: a_side, device: b, to: b_side }],
        };
        let db = Desk {
            screens: vec![screen(0, 1920, 1200, (302, 189))],
            links: vec![EdgeLink { from: b_side, device: a, to: a_side }],
        };
        BTreeMap::from([(a, da), (b, db)])
    }

    #[test]
    fn a_crossing_needs_both_sides_to_agree() {
        let (a, b, c) = ids();
        let mut desks = pair(a, b);
        let links = Links::agreed(&desks);
        let arrival = links.cross(a, Point { screen: 0, x: 2559, y: 700 }, Edge::Right).unwrap();
        assert_eq!(arrival.device, b);
        assert_eq!(arrival.at.x, 0);
        assert!(links.arrives(a, b, arrival.at, arrival.edge));
        // Not where no link is, nor in a corner.
        assert!(links.cross(a, Point { screen: 0, x: 2559, y: 10 }, Edge::Right).is_none());
        assert!(links.cross(a, Point { screen: 0, x: 0, y: 700 }, Edge::Left).is_none());
        // C claims a link into B; B never placed C, so it links nothing.
        let c_side = Side { screen: 0, edge: Edge::Right, span: Span { start: 100, end: 500 } };
        let b_left = Side { screen: 0, edge: Edge::Left, span: Span { start: 24, end: 1176 } };
        desks.insert(
            c,
            Desk {
                screens: vec![screen(0, 1920, 1080, (0, 0))],
                links: vec![EdgeLink { from: c_side, device: b, to: b_left }],
            },
        );
        let links = Links::agreed(&desks);
        assert!(links.cross(c, Point { screen: 0, x: 1919, y: 200 }, Edge::Right).is_none());
        assert!(!links.arrives(c, b, Point { screen: 0, x: 0, y: 200 }, Edge::Left));
        // B's screen changes so the link names a screen that is gone: nothing links.
        desks.get_mut(&b).unwrap().screens[0].id = 7;
        let desk_b = desks[&b].clone();
        assert!(!desk_b.within_limits(), "a link from a missing screen is out of limits");
        assert!(Links::agreed(&desks).cross(a, Point { screen: 0, x: 2559, y: 700 }, Edge::Right).is_none());
    }

    #[test]
    fn desks_are_bounded() {
        let (_, b, _) = ids();
        let ok = Side { screen: 0, edge: Edge::Right, span: Span { start: 24, end: 1000 } };
        let far = Side { screen: 0, edge: Edge::Left, span: Span { start: 24, end: 1000 } };
        let desk = |links: Vec<EdgeLink>| Desk { screens: vec![screen(0, 1920, 1080, (0, 0))], links };
        assert!(desk(vec![EdgeLink { from: ok, device: b, to: far }]).within_limits());
        let corner = Side { span: Span { start: 0, end: 1000 }, ..ok };
        assert!(!desk(vec![EdgeLink { from: corner, device: b, to: far }]).within_limits());
        let wrong_edge = Side { edge: Edge::Top, ..far };
        assert!(!desk(vec![EdgeLink { from: ok, device: b, to: wrong_edge }]).within_limits());
        let overlapping = Side { span: Span { start: 500, end: 1050 }, ..ok };
        let two = vec![EdgeLink { from: ok, device: b, to: far }, EdgeLink { from: overlapping, device: b, to: far }];
        assert!(!desk(two).within_limits());
        let many = Desk { screens: (0..17).map(|i| screen(i, 100, 100, (0, 0))).collect(), links: vec![] };
        assert!(!many.within_limits());
        let twin = Desk { screens: vec![screen(1, 100, 100, (0, 0)), screen(1, 100, 100, (0, 0))], links: vec![] };
        assert!(!twin.within_limits());
        let huge = Desk { screens: vec![screen(0, MAX_SCREEN_PX + 1, 100, (0, 0))], links: vec![] };
        assert!(!huge.within_limits());
    }

    #[test]
    fn push_through_needs_distance_or_time() {
        let mut p = Push::default();
        assert!(!p.press(Edge::Right, 10, 0));
        assert!(!p.press(Edge::Right, 10, 50));
        assert!(p.press(Edge::Right, 10, 60), "30 px");
        assert!(!p.press(Edge::Right, 1, 100));
        assert!(p.press(Edge::Right, 1, 220), "120 ms");
        assert!(!p.press(Edge::Right, 20, 300));
        p.release();
        assert!(!p.press(Edge::Right, 20, 310), "moving away starts over");
        assert!(!p.press(Edge::Left, 20, 320), "another edge starts over");
    }

    #[test]
    fn the_same_hand_movement_covers_the_same_distance_on_every_screen() {
        // A 27" 2560x1440 desktop at home, a 14" 1920x1200 laptop as target.
        let home = screen(0, 2560, 1440, (597, 336));
        let laptop = screen(0, 1920, 1200, (302, 189));
        let mut m = Mover::default();
        let (mut tx, mut hx) = (0i64, 0i64);
        let mut mh = Mover::default();
        for _ in 0..1000 {
            tx += m.step((3, 0), 10, &home, &laptop).0;
            hx += mh.step((3, 0), 10, &home, &home).0;
        }
        assert_eq!(hx, 3000, "speed 10 is one pixel per count at home");
        let home_mm = hx as f64 * 597.0 / 2560.0;
        let laptop_mm = tx as f64 * 302.0 / 1920.0;
        assert!((home_mm - laptop_mm).abs() < 0.2, "{home_mm} mm at home, {laptop_mm} mm on the laptop");
        // Slow movement adds up instead of being lost.
        let mut slow = Mover::default();
        let moved: i64 = (0..64).map(|_| slow.step((1, 0), 1, &home, &home).0).sum();
        assert_eq!(moved, 2, "speed 1 is 1/32 of a pixel per count");
    }

    fn arb_screen() -> impl Strategy<Value = Screen> {
        (100u32..8000, 100u32..5000, 0u32..1500, 0u32..900, 50u16..300).prop_map(|(w, h, mw, mh, scale)| Screen {
            id: 0,
            px: (w, h),
            mm: (mw, mh),
            scale,
            primary: true,
        })
    }

    proptest! {
        #[test]
        fn every_point_on_a_link_lands_on_the_other_screen_and_comes_back(
            sa in arb_screen(), sb in arb_screen(), fa in 0u32..1000, ta in 0u32..1000, fb in 0u32..1000, tb in 0u32..1000,
            pick in 0u32..10_000,
        ) {
            let (a, b, _) = ids();
            let span = |s: &Screen, edge: Edge, f: u32, t: u32| {
                let room = s.edge_len(edge) - 2 * CORNER_PX;
                let (lo, hi) = (f.min(t) * room / 1000, f.max(t) * room / 1000);
                Span { start: CORNER_PX + lo, end: CORNER_PX + hi.max(lo + 1) }
            };
            let a_side = Side { screen: 0, edge: Edge::Right, span: span(&sa, Edge::Right, fa, ta) };
            let b_side = Side { screen: 0, edge: Edge::Left, span: span(&sb, Edge::Left, fb, tb) };
            let desks = BTreeMap::from([
                (a, Desk { screens: vec![sa], links: vec![EdgeLink { from: a_side, device: b, to: b_side }] }),
                (b, Desk { screens: vec![sb], links: vec![EdgeLink { from: b_side, device: a, to: a_side }] }),
            ]);
            prop_assert!(desks.values().all(Desk::within_limits));
            let links = Links::agreed(&desks);
            let y = a_side.span.start + pick % a_side.span.len();
            let there = links.cross(a, Point { screen: 0, x: sa.px.0 - 1, y }, Edge::Right).unwrap();
            prop_assert_eq!(there.device, b);
            prop_assert!(sb.contains(there.at.x, there.at.y));
            prop_assert!(b_side.span.contains(there.at.y), "never in a corner dead zone");
            prop_assert!(links.arrives(a, b, there.at, there.edge));
            let back = links.cross(b, there.at, Edge::Left).unwrap();
            prop_assert_eq!(back.device, a);
            prop_assert!(sa.contains(back.at.x, back.at.y));
            // Within one pixel of the coarser side.
            let slack = a_side.span.len().div_ceil(b_side.span.len()).max(1);
            prop_assert!(back.at.y.abs_diff(y) <= slack, "{} -> {} -> {} (slack {})", y, there.at.y, back.at.y, slack);
        }

        #[test]
        fn mapping_stays_inside_the_target_span(p in 0u32..40_000, fs in 0u32..20_000, fl in 1u32..20_000, ts in 0u32..20_000, tl in 1u32..20_000) {
            let (from, to) = (Span { start: fs, end: fs + fl }, Span { start: ts, end: ts + tl });
            prop_assert!(to.contains(map(p, from, to)));
        }
    }
}
