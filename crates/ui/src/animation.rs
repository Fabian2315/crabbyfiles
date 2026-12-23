//! Animation primitives: easing, tweens, springs, hover fades.
//! Tick-based, host-driven; hover fades honour reduced motion by
//! snapping straight to their target.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Easing {
    Linear,
    EaseIn,
    EaseOut,
    EaseInOut,
    EaseOutCubic,
    EaseOutBack,
}

impl Easing {
    pub fn apply(self, t: f32) -> f32 {
        let t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        match self {
            Easing::Linear => t,
            Easing::EaseIn => t * t,
            Easing::EaseOut => 1.0 - (1.0 - t) * (1.0 - t),
            Easing::EaseInOut => {
                if t < 0.5 {
                    2.0 * t * t
                } else {
                    1.0 - (-2.0 * t + 2.0).powi(2) / 2.0
                }
            }
            Easing::EaseOutCubic => 1.0 - (1.0 - t).powi(3),
            Easing::EaseOutBack => {
                let c = 1.70158f32;
                1.0 + (c + 1.0) * (t - 1.0).powi(3) + c * (t - 1.0).powi(2)
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Tween {
    pub from: f32,
    pub to: f32,
    pub duration: f32, // seconds
    pub elapsed: f32,
    pub easing: Easing,
}

fn bounded(v: f32) -> f32 {
    // Extreme-but-finite endpoints overflow (to - from) to inf
    // and poison every interpolated value; UI quantities live
    // far inside this envelope.
    if v.is_finite() {
        v.clamp(-1.0e9, 1.0e9)
    } else {
        0.0
    }
}

impl Tween {
    pub fn new(from: f32, to: f32, duration: f32, easing: Easing) -> Self {
        let fin = bounded;
        Self {
            from: fin(from),
            to: fin(to),
            duration: if duration.is_finite() {
                duration.clamp(0.0, 3600.0)
            } else {
                0.0
            },
            elapsed: 0.0,
            easing,
        }
    }
    pub fn value(&self) -> f32 {
        if !(self.duration > 0.0) {
            return bounded(self.to);
        }
        let from = bounded(self.from);
        let to = if self.to.is_finite() {
            bounded(self.to)
        } else {
            from
        };
        let t = (self.elapsed / self.duration).clamp(0.0, 1.0);
        from + (to - from) * self.easing.apply(t)
    }
    /// Eased progress 0..=1 (1 when duration is zero).
    pub fn progress(&self) -> f32 {
        if !(self.duration > 0.0) {
            return 1.0;
        }
        self.easing
            .apply((self.elapsed / self.duration).clamp(0.0, 1.0))
    }
    pub fn remaining(&self) -> f32 {
        if self.duration.is_finite() && self.elapsed.is_finite() {
            (self.duration - self.elapsed).max(0.0)
        } else {
            0.0
        }
    }
    pub fn done(&self) -> bool {
        !(self.duration > 0.0) || self.elapsed >= self.duration
    }
    /// Advance by dt seconds; returns current value. Non-finite
    /// or negative dt is ignored (a bad clock must not finish or
    /// rewind animations).
    pub fn tick(&mut self, dt: f32) -> f32 {
        if dt.is_finite() && dt > 0.0 && self.duration.is_finite() {
            self.elapsed = (self.elapsed.max(0.0) + dt).min(self.duration.max(0.0));
        }
        if !(self.duration > 0.0) {
            self.elapsed = 0.0;
        }
        self.value()
    }
    pub fn retarget(&mut self, to: f32) {
        self.from = self.value();
        self.to = if to.is_finite() {
            bounded(to)
        } else {
            self.from
        };
        self.elapsed = 0.0;
    }
    /// Jump straight to the end (reduced-motion path).
    pub fn finish(&mut self) -> f32 {
        self.elapsed = self.duration.max(0.0);
        self.value()
    }
}

/// Damped spring toward a target (semi-implicit Euler, substepped).
#[derive(Clone, Copy, Debug)]
pub struct Spring {
    pub value: f32,
    pub velocity: f32,
    pub target: f32,
    pub stiffness: f32,
    pub damping: f32,
}

impl Spring {
    pub fn new(value: f32, target: f32) -> Self {
        let fin = bounded;
        Self {
            value: fin(value),
            velocity: 0.0,
            target: fin(target),
            stiffness: 170.0,
            damping: 26.0,
        }
    }
    pub fn with_params(mut self, stiffness: f32, damping: f32) -> Self {
        // Negative/NaN stiffness or damping makes the integrator
        // diverge to inf; clamp to the stable envelope.
        self.stiffness = if stiffness.is_finite() && stiffness > 0.0 {
            stiffness.clamp(1.0, 10_000.0)
        } else {
            170.0
        };
        self.damping = if damping.is_finite() && damping >= 0.0 {
            damping.clamp(0.0, 1_000.0)
        } else {
            26.0
        };
        self
    }
    pub fn retarget(&mut self, target: f32) {
        if target.is_finite() {
            self.target = bounded(target);
        }
    }
    pub fn snap(&mut self) -> f32 {
        self.value = bounded(self.target);
        self.velocity = 0.0;
        self.value
    }
    pub fn settled(&self) -> bool {
        self.value.is_finite()
            && self.target.is_finite()
            && (self.value - self.target).abs() < 0.001
            && self.velocity.abs() < 0.001
    }
    pub fn tick(&mut self, dt: f32) -> f32 {
        if !(self.value.is_finite()
            && self.target.is_finite()
            && self.velocity.is_finite()
            && self.stiffness.is_finite()
            && self.damping.is_finite())
        {
            return self.snap();
        }
        // Corrupt pub fields: re-clamp params into the stable
        // envelope before integrating.
        self.value = bounded(self.value);
        self.target = bounded(self.target);
        self.velocity = bounded(self.velocity);
        self.stiffness = self.stiffness.clamp(1.0, 10_000.0);
        self.damping = self.damping.clamp(0.0, 1_000.0);
        let mut remaining = if dt.is_finite() {
            dt.clamp(0.0, 0.1)
        } else {
            0.0
        };
        while remaining > 0.0 {
            let h = remaining.min(1.0 / 240.0);
            let accel = -self.stiffness * (self.value - self.target) - self.damping * self.velocity;
            self.velocity += accel * h;
            self.value += self.velocity * h;
            remaining -= h;
        }
        if !(self.value.is_finite() && self.velocity.is_finite()) {
            return self.snap();
        }
        if self.settled() {
            self.value = self.target;
            self.velocity = 0.0;
        }
        self.value
    }
}

/// One hover highlight fading in/out. `value` is the eased opacity
/// factor in `0.0..=1.0`; the host blends its hover colour by it.
/// Fading in is a touch quicker than out (120 ms vs 180 ms), which
/// reads as responsive without flickering when the pointer skims
/// across rows. With reduced motion the value snaps to the target.
#[derive(Clone, Copy, Debug)]
pub struct HoverFade {
    value: f32,
    target: f32,
}

pub const HOVER_IN_SECS: f32 = 0.12;
pub const HOVER_OUT_SECS: f32 = 0.18;

impl Default for HoverFade {
    fn default() -> Self {
        Self::new()
    }
}

impl HoverFade {
    pub fn new() -> Self {
        Self {
            value: 0.0,
            target: 0.0,
        }
    }
    pub fn value(&self) -> f32 {
        self.value
    }
    pub fn target(&self) -> f32 {
        self.target
    }
    pub fn settled(&self) -> bool {
        (self.value - self.target).abs() < 0.001
    }
    /// Point the fade at `hovered`. Returns true when the target
    /// changed (the host should keep redrawing until settled).
    pub fn set_hovered(&mut self, hovered: bool, reduced_motion: bool) -> bool {
        let target = if hovered { 1.0 } else { 0.0 };
        let changed = (target - self.target).abs() > f32::EPSILON;
        self.target = target;
        if reduced_motion {
            self.value = target;
        }
        changed
    }
    /// Advance by `dt` seconds; returns the eased value. The rate is
    /// linear in time but eased in space: we move the raw progress
    /// toward the target and apply EaseOut to the distance covered,
    /// so reversing mid-fade never jumps.
    pub fn tick(&mut self, dt: f32, reduced_motion: bool) -> f32 {
        if reduced_motion {
            self.value = self.target;
            return self.value;
        }
        let duration = if self.target > self.value {
            HOVER_IN_SECS
        } else {
            HOVER_OUT_SECS
        };
        let step = if dt.is_finite() {
            (dt.max(0.0) / duration).min(1.0)
        } else {
            0.0
        };
        // Exponential approach with the same time constant gives a
        // smooth ease-out and is reversal-safe; snap when close.
        let k = 1.0 - (-step * 3.0).exp();
        self.value += (self.target - self.value) * k;
        if self.settled() {
            self.value = self.target;
        }
        self.value
    }
}

/// Hover fades for many keyed surfaces (rows, buttons, sidebar
/// entries). The host calls [`HoverMap::set`] while drawing each
/// surface, [`HoverMap::tick`] once per frame, and keeps redrawing
/// while [`HoverMap::animating`] is true. Settled invisible entries
/// are pruned so the map stays the size of the visible chrome.
#[derive(Clone, Debug, Default)]
pub struct HoverMap<K: Eq + std::hash::Hash> {
    fades: std::collections::HashMap<K, HoverFade>,
    reduced_motion: bool,
}

impl<K: Eq + std::hash::Hash + Clone> HoverMap<K> {
    pub fn new(reduced_motion: bool) -> Self {
        Self {
            fades: std::collections::HashMap::new(),
            reduced_motion,
        }
    }
    pub fn set_reduced_motion(&mut self, reduced_motion: bool) {
        self.reduced_motion = reduced_motion;
        if reduced_motion {
            for fade in self.fades.values_mut() {
                fade.tick(0.0, true);
            }
        }
    }
    pub fn reduced_motion(&self) -> bool {
        self.reduced_motion
    }
    /// Register `key`'s hover state for this frame and return its
    /// current eased opacity factor.
    pub fn set(&mut self, key: K, hovered: bool) -> f32 {
        // Bounded: keys come from row identities; a runaway
        // caller must not grow the map without limit. Settled
        // invisible entries are pruned first; beyond the cap new
        // keys report their target without being stored.
        const MAX_HOVER_ENTRIES: usize = 4096;
        if !self.fades.contains_key(&key) && self.fades.len() >= MAX_HOVER_ENTRIES {
            self.fades
                .retain(|_, f| f.target() > 0.0 || f.value() > 0.001);
            if self.fades.len() >= MAX_HOVER_ENTRIES {
                return if hovered { 1.0 } else { 0.0 };
            }
        }
        let reduced = self.reduced_motion;
        let fade = self.fades.entry(key).or_default();
        fade.set_hovered(hovered, reduced);
        fade.value()
    }
    pub fn value(&self, key: &K) -> f32 {
        self.fades.get(key).map(|f| f.value()).unwrap_or(0.0)
    }
    /// Advance every fade; returns true while any is still moving.
    pub fn tick(&mut self, dt: f32) -> bool {
        let reduced = self.reduced_motion;
        for fade in self.fades.values_mut() {
            fade.tick(dt, reduced);
        }
        self.fades
            .retain(|_, f| f.target() > 0.0 || f.value() > 0.001);
        self.animating()
    }
    pub fn animating(&self) -> bool {
        self.fades.values().any(|f| !f.settled())
    }
    pub fn len(&self) -> usize {
        self.fades.len()
    }
    pub fn is_empty(&self) -> bool {
        self.fades.is_empty()
    }
    pub fn clear(&mut self) {
        self.fades.clear();
    }
    pub fn remove(&mut self, key: &K) {
        self.fades.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easing_endpoints_and_monotonic() {
        for e in [
            Easing::Linear,
            Easing::EaseIn,
            Easing::EaseOut,
            Easing::EaseInOut,
            Easing::EaseOutCubic,
        ] {
            assert!((e.apply(0.0)).abs() < 1e-6);
            assert!((e.apply(1.0) - 1.0).abs() < 1e-6);
            assert!(e.apply(0.25) < e.apply(0.75));
        }
        assert!(Easing::EaseOutBack.apply(0.8) > 1.0); // overshoot
    }

    #[test]
    fn tween_ticks_and_retargets() {
        let mut t = Tween::new(0.0, 100.0, 1.0, Easing::Linear);
        assert_eq!(t.tick(0.5), 50.0);
        assert!(!t.done());
        assert_eq!(t.tick(0.6), 100.0);
        assert!(t.done());
        t.retarget(0.0);
        assert_eq!(t.tick(0.25), 75.0);
        let mut instant = Tween::new(1.0, 2.0, 0.0, Easing::Linear);
        assert_eq!(instant.tick(0.016), 2.0);
    }

    #[test]
    fn spring_settles_on_target() {
        let mut s = Spring::new(0.0, 100.0);
        for _ in 0..600 {
            s.tick(1.0 / 60.0);
            if s.settled() {
                break;
            }
        }
        assert!(s.settled());
        assert_eq!(s.value, 100.0);
        s.target = 0.0;
        for _ in 0..600 {
            s.tick(1.0 / 60.0);
            if s.settled() {
                break;
            }
        }
        assert_eq!(s.value, 0.0);
    }
    #[test]
    fn hover_fade_is_smooth_and_reversal_safe() {
        let mut f = HoverFade::new();
        assert_eq!(f.value(), 0.0);
        assert!(f.set_hovered(true, false));
        let mid = f.tick(0.05, false);
        assert!(mid > 0.2 && mid < 1.0, "mid-fade value {mid}");
        // Reversing mid-fade continues from the current value.
        assert!(f.set_hovered(false, false));
        let down = f.tick(0.05, false);
        assert!(down < mid && down > 0.0);
        for _ in 0..60 {
            f.tick(1.0 / 60.0, false);
        }
        assert_eq!(f.value(), 0.0);
        assert!(f.settled());
    }

    #[test]
    fn hover_fade_reduced_motion_snaps() {
        let mut f = HoverFade::new();
        f.set_hovered(true, true);
        assert_eq!(f.value(), 1.0);
        f.set_hovered(false, true);
        assert_eq!(f.value(), 0.0);
        // Turning reduced motion on mid-fade also snaps.
        f.set_hovered(true, false);
        f.tick(0.03, false);
        assert!(f.value() < 1.0);
        assert_eq!(f.tick(0.0, true), 1.0);
    }

    #[test]
    fn hover_map_tracks_and_prunes() {
        let mut map: HoverMap<&str> = HoverMap::new(false);
        assert_eq!(map.set("row-a", true), 0.0);
        assert_eq!(map.set("row-b", false), 0.0);
        assert!(map.animating());
        for _ in 0..30 {
            map.tick(1.0 / 60.0);
        }
        assert!((map.value(&"row-a") - 1.0).abs() < 0.01);
        assert_eq!(map.len(), 1, "settled invisible entries pruned");
        map.set("row-a", false);
        for _ in 0..60 {
            if !map.tick(1.0 / 60.0) {
                break;
            }
        }
        assert!(!map.animating());
        assert!(map.is_empty());
        // Reduced motion: instant, never animating.
        let mut map: HoverMap<&str> = HoverMap::new(true);
        assert_eq!(map.set("x", true), 1.0);
        assert!(!map.animating());
        map.set_reduced_motion(false);
        assert_eq!(map.set("x", false), 1.0);
        assert!(map.animating());
    }
    #[test]
    fn hostile_animation_inputs_stay_finite() {
        for e in [Easing::Linear, Easing::EaseOutBack] {
            assert!(e.apply(f32::NAN).is_finite());
            assert!(e.apply(f32::INFINITY).is_finite());
        }
        let t = Tween::new(f32::NAN, f32::INFINITY, f32::NAN, Easing::Linear);
        assert!(t.value().is_finite() && t.done());
        let mut t = Tween::new(0.0, 100.0, 1.0, Easing::Linear);
        assert_eq!(t.tick(f32::NAN), 0.0);
        assert_eq!(t.tick(-5.0), 0.0);
        assert_eq!(t.tick(0.25), 25.0);
        assert_eq!(t.progress(), 0.25);
        assert_eq!(t.remaining(), 0.75);
        assert_eq!(t.finish(), 100.0);
        t.retarget(f32::NAN);
        assert!(t.value().is_finite());
        let mut s = Spring::new(f32::NAN, 10.0).with_params(-100.0, f32::NAN);
        for _ in 0..600 {
            assert!(s.tick(1.0 / 60.0).is_finite());
        }
        assert!(s.settled());
        s.retarget(f32::INFINITY);
        assert_eq!(s.target, 10.0);
        let mut h = HoverFade::new();
        h.set_hovered(true, false);
        assert_eq!(h.tick(f32::NAN, false), 0.0);
        assert!(h.tick(10.0, false) <= 1.0);
    }

    #[test]
    fn hover_map_is_bounded() {
        let mut map = HoverMap::new(false);
        for i in 0..10_000u32 {
            map.set(i, true);
        }
        assert!(map.len() <= 4096);
        map.clear();
        assert!(map.is_empty());
        map.set(1, true);
        map.remove(&1);
        assert!(map.is_empty());
    }
    #[test]
    fn proof85_extreme_finite_endpoints_stay_finite() {
        let mut t = Tween::new(-3.0e38, 3.0e38, 1.0, Easing::Linear);
        assert!(t.tick(0.5).is_finite());
        let mut s = Spring::new(-3.0e38, 3.0e38);
        assert!(s.tick(0.016).is_finite());
        assert!(s.snap().is_finite());
    }
}
