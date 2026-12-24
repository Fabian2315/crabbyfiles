//! Leap-23 generative depth: L-systems with bracketed turtle
//! graphics, iterated function systems (chaos game), escape-time
//! fractals (Mandelbrot / Julia / Burning Ship / Newton), and
//! box-counting fractal dimension.
//!
//! Already here and deliberately *not* repeated: Perlin / value /
//! Worley noise and fBm (`procedural`), Gray-Scott and cellular
//! automata (`leap20`), wave-function collapse (`leap21`), vector
//! paths (`vector_path`). None can rewrite a grammar into a plant,
//! iterate an affine system into a fern, classify points by escape
//! time, or measure a fractal dimension.
//!
//! - **L-systems** ([`LSystem`], [`StochasticLSystem`],
//!   [`interpret`]): rewriting, turtle graphics, eight presets.
//! - **IFS** ([`chaos_game`]): seeded chaos game, fern/Sierpinski/
//!   tree/spiral presets, log-density rendering.
//! - **Fractals** ([`escape_field`], [`newton_field`]): smooth
//!   counts, cyclic palettes, statistics, Newton `z^3 - 1` basins.
//! - **Box counting** ([`box_counting_dimension`]): log-log
//!   least-squares dimension with `r^2`.
//!
//! Hardening as in earlier leaps: public entries re-validate
//! (forged/non-finite/out-of-range refused with `None`), caps
//! charged before allocation/work, checked arithmetic, iterative
//! algorithms, explicit deterministic seeds, pure std, no panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest canvas / field (pixels) this module will process.
pub const MAX_LEAP23_GEN_PIXELS: usize = 4_194_304;
/// Work budget for checked cost products (e.g. pixels x `max_iter`).
pub const MAX_LEAP23_GEN_WORK: usize = 536_870_912;
/// Longest L-system axiom, in chars.
pub const MAX_LSYSTEM_AXIOM: usize = 4_096;
/// Longest single L-system replacement string, in chars.
pub const MAX_LSYSTEM_RULE_LEN: usize = 4_096;
/// Most rules / alternatives per symbol in one L-system.
pub const MAX_LSYSTEM_RULES: usize = 64;
/// Most rewriting iterations (the length cap is the real guard).
pub const MAX_LSYSTEM_ITERATIONS: u32 = 64;
/// Longest expanded L-system string, in chars.
pub const MAX_LSYSTEM_LEN: usize = 1_000_000;
/// Most symbol visits (summed over iterations) one
/// stochastic expansion may process. Each visit does an
/// RNG draw and a weighted pick, so a stable near-cap
/// string rewritten for the full iteration count is
/// charged work, not a free loop (proof round 12).
pub const MAX_STOCHASTIC_VISITS: usize = 8_000_000;
/// Most symbol visits (summed over iterations) one
/// deterministic expansion may process; same budget as
/// the stochastic expander (proof16). A stable near-cap
/// string rewritten for the full iteration count is
/// charged work, not a free loop.
pub const MAX_LSYSTEM_VISITS: usize = MAX_STOCHASTIC_VISITS;
/// Most segments one turtle interpretation may emit.
pub const MAX_TURTLE_SEGMENTS: usize = 262_144;
/// Deepest bracket nesting a turtle may push.
pub const MAX_TURTLE_DEPTH: u32 = 1_024;
/// Turtle / point coordinates beyond this magnitude are refused.
pub const MAX_TURTLE_COORD: f64 = 1.0e7;
/// Work budget for rasterising a turtle drawing (stamps).
pub const MAX_TURTLE_RENDER_WORK: usize = 67_108_864;
/// Most affine transforms in one IFS.
pub const MAX_IFS_TRANSFORMS: usize = 64;
/// Most points one chaos game may return.
pub const MAX_IFS_POINTS: usize = 1_000_000;
/// Most burn-in iterates discarded before recording points.
pub const MAX_IFS_BURN_IN: usize = 100_000;
/// IFS iterates beyond this magnitude are divergence: refused.
pub const MAX_IFS_COORD: f64 = 1.0e6;
/// Most grid resolutions in one box-counting estimate.
pub const MAX_BOX_SCALES: usize = 32;
/// Finest box-counting grid resolution (cells per axis).
pub const MAX_BOX_RESOLUTION: u32 = 4_096;
/// Work budget for box counting (points times resolutions).
pub const MAX_BOX_COUNT_WORK: usize = 33_554_432;
/// Largest `max_iter` for an escape-time / Newton field.
pub const MAX_FRACTAL_ITER: u32 = 100_000;
/// Most palette stops for fractal colouring.
pub const MAX_FRACTAL_PALETTE: usize = 64;
/// Smooth iterations per palette cycle in [`render_fractal`].
pub const FRACTAL_PALETTE_CYCLE: f64 = 32.0;

/// Axis-aligned bounds `(min_x, min_y, max_x, max_y)`.
pub type Bounds = (f64, f64, f64, f64);

/// Deterministic xorshift64* generator (seeds are portable).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_f64(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn ensure(ok: bool) -> Option<()> {
    ok.then_some(())
}
fn valid_angle(a: f64) -> bool {
    a.is_finite() && (0.0..=360.0).contains(&a)
}
fn valid_dims(w: u32, h: u32) -> bool {
    (1..=8_192).contains(&w)
        && (1..=8_192).contains(&h)
        && (w as usize).saturating_mul(h as usize) <= MAX_LEAP23_GEN_PIXELS
}
fn new_canvas(w: u32, h: u32, bg: u32) -> Option<Canvas> {
    ensure(valid_dims(w, h))?;
    // Alpha-0 background is canonical transparent black.
    let canvas = Canvas::new(w, h, if bg >> 24 == 0 { 0 } else { bg });
    let ok = is_consistent_canvas(&canvas) && canvas.width == w && canvas.height == h;
    ok.then_some(canvas)
}
fn has_dup(symbols: impl Iterator<Item = char>) -> bool {
    let mut seen: Vec<char> = Vec::new();
    symbols.into_iter().any(|c| {
        let dup = seen.contains(&c);
        seen.push(c);
        dup
    })
}
fn grow(bounds: &mut Bounds, x: f64, y: f64) {
    bounds.0 = bounds.0.min(x);
    bounds.1 = bounds.1.min(y);
    bounds.2 = bounds.2.max(x);
    bounds.3 = bounds.3.max(y);
}
fn coord_ok(x: f64, y: f64, cap: f64) -> bool {
    x.is_finite() && y.is_finite() && x.abs() <= cap && y.abs() <= cap
}
/// Lerp two ARGB colours; `t` clamped, non-finite yields `a`.
fn lerp_argb(a: u32, b: u32, t: f64) -> u32 {
    // Premultiplied interpolation (proof round 6): stored
    // RGB under alpha 0 is invisible and must not lighten
    // the result; alpha-0 results are canonical.
    let a = if a >> 24 == 0 { 0 } else { a };
    if !t.is_finite() {
        return a;
    }
    let t = t.clamp(0.0, 1.0);
    let premul = |c: u32| -> [f64; 4] {
        let alpha = (c >> 24) as f64;
        [
            alpha,
            ((c >> 16) & 0xFF) as f64 * alpha / 255.0,
            ((c >> 8) & 0xFF) as f64 * alpha / 255.0,
            (c & 0xFF) as f64 * alpha / 255.0,
        ]
    };
    let (pa, pb) = (premul(a), premul(b));
    let mut mixed = [0f64; 4];
    for i in 0..4 {
        mixed[i] = pa[i] + (pb[i] - pa[i]) * t;
    }
    let alpha = mixed[0].round().clamp(0.0, 255.0) as u32;
    if alpha == 0 {
        return 0;
    }
    let channel = |v: f64| (v * 255.0 / mixed[0]).round().clamp(0.0, 255.0) as u32;
    (alpha << 24) | (channel(mixed[1]) << 16) | (channel(mixed[2]) << 8) | channel(mixed[3])
}

/// Fit `bounds` into a canvas with margin, preserving aspect;
/// `flip_y` maps math (y up) to screen (y down). Fields are
/// `(scale, cx, cy, w, h, flip_y)`.
struct Fit(f64, f64, f64, f64, f64, bool);

impl Fit {
    fn new(bounds: Bounds, w: u32, h: u32, flip_y: bool) -> Option<Self> {
        let (min_x, min_y, max_x, max_y) = bounds;
        ensure([min_x, min_y, max_x, max_y].iter().all(|v| v.is_finite()))?;
        ensure(min_x <= max_x && min_y <= max_y && valid_dims(w, h))?;
        let (w, h) = (w as f64, h as f64);
        let margin = (w.min(h) * 0.05).min(16.0);
        let (avail_w, avail_h) = ((w - 2.0 * margin).max(1.0), (h - 2.0 * margin).max(1.0));
        let (bw, bh) = (max_x - min_x, max_y - min_y);
        let scale = match (bw > 0.0, bh > 0.0) {
            (true, true) => (avail_w / bw).min(avail_h / bh),
            (true, false) => avail_w / bw,
            (false, true) => avail_h / bh,
            (false, false) => 1.0,
        };
        ensure(scale.is_finite() && scale > 0.0)?;
        Some(Self(
            scale,
            (min_x + max_x) / 2.0,
            (min_y + max_y) / 2.0,
            w,
            h,
            flip_y,
        ))
    }
    fn map(&self, x: f64, y: f64) -> (f64, f64) {
        let dy = if self.5 { self.2 - y } else { y - self.2 };
        (
            self.3 / 2.0 + (x - self.1) * self.0,
            self.4 / 2.0 + dy * self.0,
        )
    }
}

// L-systems: parallel rewriting

fn grammar_ok(axiom: &str, rule_count: usize, angle_deg: f64) -> bool {
    let len = axiom.chars().count();
    (1..=MAX_LSYSTEM_AXIOM).contains(&len)
        && rule_count <= MAX_LSYSTEM_RULES
        && valid_angle(angle_deg)
}

/// Deterministic context-free L-system: `axiom` rewritten in
/// parallel by `rules` (unruled symbols copy through); duplicate
/// rule symbols are refused. `angle_deg` is the turtle turn.
#[derive(Clone, Debug, PartialEq)]
pub struct LSystem {
    pub axiom: String,
    pub rules: Vec<(char, String)>,
    pub angle_deg: f64,
}

impl LSystem {
    /// Whether every field is within the module caps (public
    /// entries re-check, so forged structs are refused).
    pub fn is_valid(&self) -> bool {
        let rules = &self.rules;
        grammar_ok(&self.axiom, rules.len(), self.angle_deg)
            && !has_dup(rules.iter().map(|(s, _)| *s))
            && rules
                .iter()
                .all(|(_, r)| r.chars().count() <= MAX_LSYSTEM_RULE_LEN)
    }
    fn replacement_map(&self) -> std::collections::HashMap<char, &str> {
        // Built once per expansion: a linear rule scan per
        // symbol made stable 1M-char expansions with 64 rules
        // do billions of comparisons (proof round 6).
        self.rules.iter().map(|(s, r)| (*s, r.as_str())).collect()
    }
    /// Expand `iterations` rounds (`0` returns the axiom). Each
    /// next length is charged against [`MAX_LSYSTEM_LEN`] *before*
    /// allocating, so exponential grammars are refused.
    pub fn expand(&self, iterations: u32) -> Option<String> {
        ensure(self.is_valid() && iterations <= MAX_LSYSTEM_ITERATIONS)?;
        let replacements = self.replacement_map();
        let mut current = self.axiom.clone();
        let mut visits = 0usize;
        for _ in 0..iterations {
            visits = visits.checked_add(current.chars().count())?;
            ensure(visits <= MAX_LSYSTEM_VISITS)?;
            let (mut chars, mut bytes) = (0usize, 0usize);
            for symbol in current.chars() {
                let (c, b) = match replacements.get(&symbol) {
                    Some(r) => (r.chars().count(), r.len()),
                    None => (1, symbol.len_utf8()),
                };
                chars = chars.checked_add(c)?;
                bytes = bytes.checked_add(b)?;
                ensure(chars <= MAX_LSYSTEM_LEN)?;
            }
            let mut next = String::with_capacity(bytes);
            for symbol in current.chars() {
                match replacements.get(&symbol) {
                    Some(r) => next.push_str(r),
                    None => next.push(symbol),
                }
            }
            current = next;
        }
        Some(current)
    }
}

/// Stochastic L-system: `rules` maps a symbol to weighted
/// `(weight, replacement)` alternatives (weights positive,
/// normalised per symbol, duplicates refused).
#[derive(Clone, Debug, PartialEq)]
pub struct StochasticLSystem {
    pub axiom: String,
    pub rules: Vec<(char, Vec<(f64, String)>)>,
    pub angle_deg: f64,
}

impl StochasticLSystem {
    /// Whether every field is within the module caps.
    pub fn is_valid(&self) -> bool {
        let rules = &self.rules;
        grammar_ok(&self.axiom, rules.len(), self.angle_deg)
            && !has_dup(rules.iter().map(|(s, _)| *s))
            && rules.iter().all(|(_, alts)| {
                !alts.is_empty()
                    && alts.len() <= MAX_LSYSTEM_RULES
                    && alts.iter().all(|(w, r)| {
                        w.is_finite() && *w > 0.0 && r.chars().count() <= MAX_LSYSTEM_RULE_LEN
                    })
                    && alts.iter().map(|(w, _)| w).sum::<f64>().is_finite()
            })
    }
    /// Expand `iterations` rounds with a seeded generator (same
    /// seed, same string). Length cap checked before each append,
    /// bounding allocation by [`MAX_LSYSTEM_LEN`] plus one rule.
    pub fn expand_stochastic(&self, iterations: u32, seed: u64) -> Option<String> {
        ensure(self.is_valid() && iterations <= MAX_LSYSTEM_ITERATIONS)?;
        // Cumulative weights once per symbol: recomputing
        // the total (and rescanning) per symbol per
        // iteration made a stable string with 64
        // alternatives do ~64x the charged work (proof
        // round 12, the deterministic expander's round-6
        // lesson). Picks binary-search the cumulative.
        let rule_map: std::collections::HashMap<char, (Vec<f64>, &Vec<(f64, String)>)> = self
            .rules
            .iter()
            .map(|(s, a)| {
                let mut cumulative = Vec::with_capacity(a.len());
                let mut acc = 0.0f64;
                for (w, _) in a {
                    acc += w;
                    cumulative.push(acc);
                }
                (*s, (cumulative, a))
            })
            .collect();
        let mut rng = Rng::new(seed);
        let mut current = self.axiom.clone();
        let mut visits = 0usize;
        for _ in 0..iterations {
            visits = visits.checked_add(current.chars().count())?;
            ensure(visits <= MAX_STOCHASTIC_VISITS)?;
            let mut next = String::new();
            let mut next_chars = 0usize;
            for symbol in current.chars() {
                let alts = rule_map.get(&symbol);
                // Unruled symbols copy through without an
                // allocation per symbol.
                let piece: Option<&str> = match alts {
                    None => None,
                    Some((cumulative, alts)) => {
                        let total = *cumulative.last().unwrap_or(&0.0);
                        let pick = rng.next_f64() * total;
                        let idx = cumulative
                            .partition_point(|&edge| edge <= pick)
                            .min(alts.len() - 1);
                        Some(alts[idx].1.as_str())
                    }
                };
                next_chars += piece.map_or(1, |p| p.chars().count());
                ensure(next_chars <= MAX_LSYSTEM_LEN)?;
                match piece {
                    Some(p) => next.push_str(p),
                    None => next.push(symbol),
                }
            }
            current = next;
        }
        Some(current)
    }
}

// Turtle graphics

/// How a turtle walks an expanded string. Screen coordinates:
/// `y` down, heading `0` along `+x`, clockwise on screen (`-90`
/// is up). Alphabet: `F`/`draw_symbols` draw forward `step`
/// (`> 0`), `f` moves, `+`/`-` turn left/right `angle_deg`, `|`
/// reverses, `[`/`]` push/pop; other symbols ignored, unbalanced
/// brackets refused. `width_decay` (`0..=1`) multiplies
/// `initial_width` (pixels) per depth; `draw_symbols` excludes
/// the control symbols `+ - | [ ] f`.
#[derive(Clone, Debug, PartialEq)]
pub struct TurtleSpec {
    pub step: f64,
    pub angle_deg: f64,
    pub start_heading_deg: f64,
    pub width_decay: f64,
    pub initial_width: f64,
    pub draw_symbols: Vec<char>,
}

impl TurtleSpec {
    /// Decay `0.8`, width `1`, heading `0`, drawing only `F`.
    pub fn new(step: f64, angle_deg: f64) -> Self {
        Self {
            step,
            angle_deg,
            start_heading_deg: 0.0,
            width_decay: 0.8,
            initial_width: 1.0,
            draw_symbols: vec!['F'],
        }
    }
    /// Whether every field is within the module caps.
    pub fn is_valid(&self) -> bool {
        let (step, width, draw) = (self.step, self.initial_width, &self.draw_symbols);
        step.is_finite()
            && step > 0.0
            && step <= MAX_TURTLE_COORD
            && valid_angle(self.angle_deg)
            && self.start_heading_deg.is_finite()
            && (0.0..=1.0).contains(&self.width_decay)
            && width.is_finite()
            && width > 0.0
            && width <= 128.0
            && draw.len() <= MAX_LSYSTEM_RULES
            && !has_dup(draw.iter().copied())
            && draw.iter().all(|c| !"+-|[]f".contains(*c))
    }
}

/// One drawn segment `(x1,y1)->(x2,y2)` at bracket `depth`,
/// with render `width` in output pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TurtleSegment {
    pub x1: f64,
    pub y1: f64,
    pub x2: f64,
    pub y2: f64,
    pub depth: u32,
    pub width: f64,
}

/// Interpretation result: `segments` in walk order, `bounds`
/// over all visited positions, final position `end` (the start
/// for closed curves), `max_depth`, drawn `total_length`.
#[derive(Clone, Debug, PartialEq)]
pub struct TurtleDrawing {
    pub segments: Vec<TurtleSegment>,
    pub bounds: Bounds,
    pub end: (f64, f64),
    pub max_depth: u32,
    pub total_length: f64,
    pub draw_count: usize,
    pub move_count: usize,
}

/// Walk `expanded` with `spec` (explicit stack, no recursion).
/// Refused: invalid spec, input over [`MAX_LSYSTEM_LEN`] chars,
/// unbalanced/deeper-than-[`MAX_TURTLE_DEPTH`] brackets, over
/// [`MAX_TURTLE_SEGMENTS`] segments, coords past the cap.
pub fn interpret(expanded: &str, spec: &TurtleSpec) -> Option<TurtleDrawing> {
    ensure(spec.is_valid() && expanded.chars().count() <= MAX_LSYSTEM_LEN)?;
    let (mut x, mut y) = (0.0f64, 0.0f64);
    let mut heading = spec.start_heading_deg.rem_euclid(360.0);
    let mut stack: Vec<(f64, f64, f64)> = Vec::new();
    let mut segments: Vec<TurtleSegment> = Vec::new();
    let mut bounds: Bounds = (0.0, 0.0, 0.0, 0.0);
    let (mut max_depth, mut total_length) = (0u32, 0.0f64);
    let (mut draw_count, mut move_count) = (0usize, 0usize);
    for symbol in expanded.chars() {
        match symbol {
            '+' => heading = (heading - spec.angle_deg).rem_euclid(360.0),
            '-' => heading = (heading + spec.angle_deg).rem_euclid(360.0),
            '|' => heading = (heading + 180.0).rem_euclid(360.0),
            '[' => {
                ensure((stack.len() as u32) < MAX_TURTLE_DEPTH)?;
                stack.push((x, y, heading));
                max_depth = max_depth.max(stack.len() as u32);
            }
            ']' => (x, y, heading) = stack.pop()?,
            _ if symbol == 'f' || spec.draw_symbols.contains(&symbol) => {
                let draw = symbol != 'f';
                ensure(!draw || segments.len() < MAX_TURTLE_SEGMENTS)?;
                let rad = heading.to_radians();
                let (nx, ny) = (x + spec.step * rad.cos(), y + spec.step * rad.sin());
                ensure(coord_ok(nx, ny, MAX_TURTLE_COORD))?;
                if draw {
                    let depth = stack.len() as u32;
                    let width = spec.initial_width * spec.width_decay.powi(depth as i32);
                    segments.push(TurtleSegment {
                        x1: x,
                        y1: y,
                        x2: nx,
                        y2: ny,
                        depth,
                        width,
                    });
                    total_length += spec.step;
                    draw_count += 1;
                } else {
                    move_count += 1;
                }
                x = nx;
                y = ny;
                grow(&mut bounds, x, y);
            }
            _ => {} // rewriting variable: no turtle action
        }
    }
    ensure(stack.is_empty())?; // unclosed '[' refused
    Some(TurtleDrawing {
        segments,
        bounds,
        end: (x, y),
        max_depth,
        total_length,
        draw_count,
        move_count,
    })
}

/// Named L-system plus suggested `iterations`, start heading
/// and `draw_symbols`: everything needed to render it.
#[derive(Clone, Debug, PartialEq)]
pub struct LSystemPreset {
    pub name: &'static str,
    pub system: LSystem,
    pub iterations: u32,
    pub start_heading_deg: f64,
    pub draw_symbols: Vec<char>,
}

impl LSystemPreset {
    /// Whether the preset would expand and interpret cleanly.
    pub fn is_valid(&self) -> bool {
        self.system.is_valid()
            && self.iterations <= MAX_LSYSTEM_ITERATIONS
            && self.start_heading_deg.is_finite()
            && self.turtle_spec(1.0).is_valid()
    }
    /// The turtle spec this preset suggests for a given step.
    pub fn turtle_spec(&self, step: f64) -> TurtleSpec {
        TurtleSpec {
            start_heading_deg: self.start_heading_deg,
            draw_symbols: self.draw_symbols.clone(),
            ..TurtleSpec::new(step, self.system.angle_deg)
        }
    }
    /// Expand and interpret at the suggested iteration count.
    pub fn drawing(&self, step: f64) -> Option<TurtleDrawing> {
        ensure(self.is_valid())?;
        interpret(
            &self.system.expand(self.iterations)?,
            &self.turtle_spec(step),
        )
    }
    /// Expand, interpret and rasterise in one call.
    pub fn render(&self, step: f64, w: u32, h: u32, bg: u32, colour: u32) -> Option<Canvas> {
        render_turtle(&self.drawing(step)?, w, h, bg, colour)
    }
}

fn preset(
    name: &'static str,
    axiom: &str,
    rules: &[(char, &str)],
    angle: f64,
    iters: u32,
    heading: f64,
    draw: &[char],
) -> LSystemPreset {
    let rules = rules.iter().map(|(s, r)| (*s, r.to_string())).collect();
    let system = LSystem {
        axiom: axiom.to_string(),
        rules,
        angle_deg: angle,
    };
    LSystemPreset {
        name,
        system,
        iterations: iters,
        start_heading_deg: heading,
        draw_symbols: draw.to_vec(),
    }
}

/// Koch curve: `4^n` segments at iteration `n`.
pub fn koch_curve() -> LSystemPreset {
    let rules = &[('F', "F+F--F+F")];
    preset("Koch curve", "F", rules, 60.0, 4, 0.0, &['F'])
}
/// Koch snowflake: `3 * 4^n` segments, closed curve.
pub fn koch_snowflake() -> LSystemPreset {
    let rules = &[('F', "F+F--F+F")];
    preset("Koch snowflake", "F--F--F", rules, 60.0, 4, 0.0, &['F'])
}
/// Sierpinski arrowhead: `A` and `B` both draw, `3^n` segments.
pub fn sierpinski_arrowhead() -> LSystemPreset {
    let rules = &[('A', "B-A-B"), ('B', "A+B+A")];
    preset(
        "Sierpinski arrowhead",
        "A",
        rules,
        60.0,
        6,
        0.0,
        &['A', 'B'],
    )
}
/// Dragon curve: `2^n` segments at iteration `n`.
pub fn dragon_curve() -> LSystemPreset {
    let rules = &[('X', "X+YF+"), ('Y', "-FX+Y")];
    preset("Dragon curve", "FX", rules, 90.0, 10, 0.0, &['F'])
}
/// Hilbert curve: `4^n - 1` segments at order `n`.
pub fn hilbert_curve() -> LSystemPreset {
    let rules = &[('A', "+BF-AFA-FB+"), ('B', "-AF+BFB+FA-")];
    preset("Hilbert curve", "A", rules, 90.0, 5, 0.0, &['F'])
}
/// Levy C curve: `2^n` segments at iteration `n`.
pub fn levy_c_curve() -> LSystemPreset {
    let rules = &[('F', "+F--F+")];
    preset("Levy C curve", "F", rules, 45.0, 10, 0.0, &['F'])
}
/// Fractal plant (classic bracketed example), growing up.
pub fn fractal_plant() -> LSystemPreset {
    let rules = &[('X', "F+[[X]-X]-F[-FX]+X"), ('F', "FF")];
    preset("Fractal plant", "X", rules, 25.0, 5, -90.0, &['F'])
}
/// Binary tree: `1 -> 11`, `0 -> 1[0]0`, both draw; segments
/// `2^n + n * 2^(n-1)` at iteration `n`, growing up.
pub fn binary_tree() -> LSystemPreset {
    let rules = &[('1', "11"), ('0', "1[0]0")];
    preset("Binary tree", "0", rules, 45.0, 7, -90.0, &['0', '1'])
}
/// Every built-in preset, in a stable order.
pub fn lsystem_presets() -> Vec<LSystemPreset> {
    [
        koch_curve(),
        koch_snowflake(),
        sierpinski_arrowhead(),
        dragon_curve(),
        hilbert_curve(),
        levy_c_curve(),
        fractal_plant(),
        binary_tree(),
    ]
    .into_iter()
    .collect()
}

/// Re-validate a (possibly forged) drawing; recomputed bounds.
fn validated_drawing_bounds(d: &TurtleDrawing) -> Option<Bounds> {
    ensure(!d.segments.is_empty() && d.segments.len() <= MAX_TURTLE_SEGMENTS)?;
    ensure(d.max_depth <= MAX_TURTLE_DEPTH && d.total_length.is_finite() && d.total_length >= 0.0)?;
    ensure(coord_ok(d.end.0, d.end.1, MAX_TURTLE_COORD))?;
    let mut bounds: Bounds = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for seg in &d.segments {
        ensure(coord_ok(seg.x1, seg.y1, MAX_TURTLE_COORD))?;
        ensure(coord_ok(seg.x2, seg.y2, MAX_TURTLE_COORD))?;
        ensure(seg.depth <= MAX_TURTLE_DEPTH && (0.0..=128.0).contains(&seg.width))?;
        grow(&mut bounds, seg.x1, seg.y1);
        grow(&mut bounds, seg.x2, seg.y2);
    }
    // Stored bounds must at least contain the segments.
    let slack = 1.0e-6 + 1.0e-9 * (bounds.2.abs() + bounds.3.abs());
    let (b0, b1, b2, b3) = d.bounds;
    ensure([b0, b1, b2, b3].iter().all(|v| v.is_finite()))?;
    ensure(b0 <= bounds.0 + slack && b1 <= bounds.1 + slack)?;
    ensure(b2 >= bounds.2 - slack && b3 >= bounds.3 - slack)?;
    Some(bounds)
}

/// Rasterise a drawing fitted into `w`x`h`, shading `from`
/// (depth 0) to `to` (deepest bracket). Width is in output
/// pixels; wide segments stamp discs along a DDA walk. Stamp
/// work is charged against [`MAX_TURTLE_RENDER_WORK`] first.
pub fn render_turtle_shaded(
    d: &TurtleDrawing,
    w: u32,
    h: u32,
    bg: u32,
    from: u32,
    to: u32,
) -> Option<Canvas> {
    let fit = Fit::new(validated_drawing_bounds(d)?, w, h, false)?;
    let mut mapped = Vec::with_capacity(d.segments.len());
    let mut work = 0usize;
    for seg in &d.segments {
        let (ax, ay) = fit.map(seg.x1, seg.y1);
        let (bx, by) = fit.map(seg.x2, seg.y2);
        // Width up to the validated 128 stamps at its
        // full radius; clamping to 32 drew half-width
        // strokes (proof round 15). Stamp work is
        // charged below against the render cap.
        let radius = ((seg.width - 1.0) / 2.0).round().clamp(0.0, 64.0) as i32;
        let steps = (bx - ax).abs().max((by - ay).abs()).ceil() as usize;
        let stamp = (2 * radius as usize + 1).saturating_pow(2);
        work = work.checked_add(steps.saturating_add(1).saturating_mul(stamp))?;
        ensure(work <= MAX_TURTLE_RENDER_WORK)?;
        let t = seg.depth as f64 / d.max_depth.max(1) as f64;
        mapped.push((ax, ay, bx, by, radius, lerp_argb(from, to, t)));
    }
    let mut canvas = new_canvas(w, h, bg)?;
    for (ax, ay, bx, by, radius, colour) in mapped {
        let steps = (bx - ax).abs().max((by - ay).abs()).ceil() as i32;
        for i in 0..=steps {
            let t = i as f64 / steps.max(1) as f64;
            let cx = (ax + (bx - ax) * t).round() as i32;
            let cy = (ay + (by - ay) * t).round() as i32;
            for dy in -radius..=radius {
                for dx in -radius..=radius {
                    let (px, py) = (cx + dx, cy + dy);
                    if dx * dx + dy * dy <= radius * radius + radius
                        && px >= 0
                        && py >= 0
                        && (px as u32) < w
                        && (py as u32) < h
                    {
                        canvas.pixels[py as usize * w as usize + px as usize] = colour;
                    }
                }
            }
        }
    }
    Some(canvas)
}

/// Rasterise a drawing in one colour; see [`render_turtle_shaded`].
pub fn render_turtle(d: &TurtleDrawing, w: u32, h: u32, bg: u32, colour: u32) -> Option<Canvas> {
    render_turtle_shaded(d, w, h, bg, colour, colour)
}

// Iterated function systems: the chaos game

/// One affine map `(x, y) -> (a*x + b*y + e, c*x + d*y + f)`
/// with its (unnormalised) selection `probability`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Affine2 {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: f64,
    pub e: f64,
    pub f: f64,
    pub probability: f64,
}

impl Affine2 {
    /// Whether coefficients are finite, probability finite `>= 0`.
    pub fn is_valid(&self) -> bool {
        let coeffs = [self.a, self.b, self.c, self.d, self.e, self.f];
        coeffs.iter().all(|v| v.is_finite())
            && self.probability.is_finite()
            && self.probability >= 0.0
    }
    /// Apply the map to a point.
    pub fn apply(&self, x: f64, y: f64) -> (f64, f64) {
        (
            self.a * x + self.b * y + self.e,
            self.c * x + self.d * y + self.f,
        )
    }
}

fn trs(tx: f64, ty: f64, rot_deg: f64, sx: f64, sy: f64, p: f64) -> Affine2 {
    let (sin, cos) = rot_deg.to_radians().sin_cos();
    Affine2 {
        a: sx * cos,
        b: -sy * sin,
        c: sx * sin,
        d: sy * cos,
        e: tx,
        f: ty,
        probability: p,
    }
}

/// Affine map from translation, rotation (degrees CCW, math
/// coords) and axis scales; `p` is the selection probability.
pub fn affine_from_trs(tx: f64, ty: f64, rot: f64, sx: f64, sy: f64, p: f64) -> Option<Affine2> {
    ensure([tx, ty, rot, sx, sy].iter().all(|v| v.is_finite()))?;
    let map = trs(tx, ty, rot, sx, sy, p);
    map.is_valid().then_some(map)
}

/// Chaos game from the origin: discard `burn` iterates, record
/// `points` (math coords, y up) choosing maps by normalised
/// probability; deterministic given `seed`. Refused: empty/
/// over-cap/invalid maps, zero total probability, divergence.
pub fn chaos_game(t: &[Affine2], points: usize, seed: u64, burn: usize) -> Option<Vec<(f64, f64)>> {
    ensure(!t.is_empty() && t.len() <= MAX_IFS_TRANSFORMS)?;
    ensure(points >= 1 && points <= MAX_IFS_POINTS && burn <= MAX_IFS_BURN_IN)?;
    ensure(t.iter().all(|t| t.is_valid()))?;
    // Probabilities are weights: normalise by the largest
    // so [1e308, 1e308] is the same game as [1, 1], not an
    // overflow refusal (proof16).
    let max_p = t.iter().map(|t| t.probability).fold(0.0f64, f64::max);
    ensure(max_p > 0.0)?;
    let weights: Vec<f64> = t.iter().map(|t| t.probability / max_p).collect();
    let total: f64 = weights.iter().sum();
    ensure(total.is_finite() && total > 0.0)?;
    let mut rng = Rng::new(seed);
    let (mut x, mut y) = (0.0f64, 0.0f64);
    let mut out = Vec::with_capacity(points);
    for i in 0..(burn + points) {
        let mut pick = rng.next_f64() * total;
        let mut chosen = &t[t.len() - 1];
        for (t, &w) in t.iter().zip(&weights) {
            if pick < w {
                chosen = t;
                break;
            }
            pick -= w;
        }
        let next = chosen.apply(x, y);
        x = next.0;
        y = next.1;
        ensure(coord_ok(x, y, MAX_IFS_COORD))?;
        if i >= burn {
            out.push((x, y));
        }
    }
    Some(out)
}

/// Barnsley fern: the classic four maps.
pub fn barnsley_fern() -> Vec<Affine2> {
    let m = |a, b, c, d, e, f, probability| Affine2 {
        a,
        b,
        c,
        d,
        e,
        f,
        probability,
    };
    vec![
        m(0.0, 0.0, 0.0, 0.16, 0.0, 0.0, 0.01),
        m(0.85, 0.04, -0.04, 0.85, 0.0, 1.6, 0.85),
        m(0.20, -0.26, 0.23, 0.22, 0.0, 1.6, 0.07),
        m(-0.15, 0.28, 0.26, 0.24, 0.0, 0.44, 0.07),
    ]
}
/// Sierpinski triangle: three half-scale corner maps;
/// dimension `log 3 / log 2 ~= 1.585`.
pub fn sierpinski_ifs() -> Vec<Affine2> {
    vec![
        trs(0.0, 0.0, 0.0, 0.5, 0.5, 1.0 / 3.0),
        trs(0.5, 0.0, 0.0, 0.5, 0.5, 1.0 / 3.0),
        trs(0.25, 0.433_012_701_892_219_3, 0.0, 0.5, 0.5, 1.0 / 3.0),
    ]
}
/// Symmetric fractal tree, derived: thin trunk plus branch
/// maps rotated +/-32 degrees, scale 0.72, from the trunk top.
pub fn fractal_tree_ifs() -> Vec<Affine2> {
    vec![
        trs(0.0, 0.0, 0.0, 0.08, 0.55, 0.18),
        trs(0.0, 0.55, 32.0, 0.72, 0.72, 0.41),
        trs(0.0, 0.55, -32.0, 0.72, 0.72, 0.41),
    ]
}
/// Spiral IFS, derived: a weighted rotated contraction
/// sweeping the arm, a small counter-rotated centre map.
pub fn spiral_ifs() -> Vec<Affine2> {
    vec![
        trs(0.22, 0.0, 14.0, 0.88, 0.88, 0.88),
        trs(0.0, 0.18, -38.0, 0.32, 0.32, 0.12),
    ]
}

/// Validate a point cloud and return its bounds.
fn point_bounds(points: &[(f64, f64)]) -> Option<Bounds> {
    ensure(!points.is_empty() && points.len() <= MAX_IFS_POINTS)?;
    let mut bounds: Bounds = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for &(x, y) in points {
        ensure(coord_ok(x, y, MAX_TURTLE_COORD))?;
        grow(&mut bounds, x, y);
    }
    Some(bounds)
}

/// Render points (y up) fitted into a canvas, shading by log
/// hit-density from `bg` toward `colour`, so dense regions
/// saturate and sparse fronds stay visible.
pub fn render_points_density(
    pts: &[(f64, f64)],
    w: u32,
    h: u32,
    bg: u32,
    colour: u32,
) -> Option<Canvas> {
    let fit = Fit::new(point_bounds(pts)?, w, h, true)?;
    let mut hits = vec![0u32; w as usize * h as usize];
    let mut max_hits = 0u32;
    for &(x, y) in pts {
        let (px, py) = fit.map(x, y);
        let px = (px.round() as i32).clamp(0, w as i32 - 1) as usize;
        let py = (py.round() as i32).clamp(0, h as i32 - 1) as usize;
        let cell = &mut hits[py * w as usize + px];
        *cell = cell.saturating_add(1);
        max_hits = max_hits.max(*cell);
    }
    let mut canvas = new_canvas(w, h, bg)?;
    let denom = (1.0 + max_hits as f64).ln();
    for (pixel, &count) in canvas.pixels.iter_mut().zip(hits.iter()) {
        if count > 0 {
            *pixel = lerp_argb(bg, colour, (1.0 + count as f64).ln() / denom);
        }
    }
    Some(canvas)
}

/// Box-counting result: slope `dimension`, `intercept`, fit
/// `r_squared`, and `(resolution, occupied cells)` counts.
#[derive(Clone, Debug, PartialEq)]
pub struct BoxCountReport {
    pub dimension: f64,
    pub intercept: f64,
    pub r_squared: f64,
    pub counts: Vec<(u32, usize)>,
}

/// Box-counting dimension: points normalised per-axis to the
/// unit square (zero-extent axis maps to 0.5), occupied cells
/// counted at each `scales` resolution (strictly increasing,
/// `2..=`[`MAX_BOX_RESOLUTION`]); slope of `log count` vs
/// `log resolution`. Work charged before counting.
pub fn box_counting_dimension(points: &[(f64, f64)], scales: &[u32]) -> Option<BoxCountReport> {
    let (min_x, min_y, max_x, max_y) = point_bounds(points)?;
    ensure(points.len() >= 2 && !(min_x == max_x && min_y == max_y))?;
    ensure(scales.len() >= 2 && scales.len() <= MAX_BOX_SCALES)?;
    // Charge the per-scale sort too: points x scales
    // alone undercharged 250k points x 11 sorts
    // (proof round 13).
    let sort_factor = (usize::BITS - points.len().leading_zeros()).max(1) as usize;
    ensure(
        points
            .len()
            .checked_mul(scales.len())?
            .checked_mul(sort_factor)?
            <= MAX_BOX_COUNT_WORK,
    )?;
    ensure(
        scales
            .iter()
            .all(|&s| (2..=MAX_BOX_RESOLUTION).contains(&s)),
    )?;
    ensure(scales.windows(2).all(|w| w[0] < w[1]))?;
    let (span_x, span_y) = (max_x - min_x, max_y - min_y);
    let norm = |v: f64, min: f64, span: f64| if span > 0.0 { (v - min) / span } else { 0.5 };
    let unit: Vec<(f64, f64)> = points
        .iter()
        .map(|&(x, y)| (norm(x, min_x, span_x), norm(y, min_y, span_y)))
        .collect();
    let mut counts = Vec::with_capacity(scales.len());
    let mut keys = Vec::with_capacity(unit.len());
    for &res in scales {
        keys.clear();
        for &(u, v) in &unit {
            let cx = ((u * res as f64) as u32).min(res - 1) as u64;
            let cy = ((v * res as f64) as u32).min(res - 1) as u64;
            keys.push(cx * res as u64 + cy);
        }
        keys.sort_unstable();
        keys.dedup();
        counts.push((res, keys.len()));
    }
    // Constant occupied-cell counts carry no scaling
    // evidence: two points at every resolution reported
    // dimension 0 with r^2 = 1 (proof round 13).
    if counts.iter().all(|&(_, c)| c == counts[0].1) {
        return None;
    }
    let n = counts.len() as f64;
    let xs: Vec<f64> = counts.iter().map(|&(r, _)| (r as f64).ln()).collect();
    let ys: Vec<f64> = counts.iter().map(|&(_, c)| (c as f64).ln()).collect();
    let (mean_x, mean_y) = (xs.iter().sum::<f64>() / n, ys.iter().sum::<f64>() / n);
    let sxy: f64 = xs
        .iter()
        .zip(&ys)
        .map(|(x, y)| (x - mean_x) * (y - mean_y))
        .sum();
    let sxx: f64 = xs.iter().map(|x| (x - mean_x) * (x - mean_x)).sum();
    ensure(sxx.is_finite() && sxx > 0.0)?;
    let dimension = sxy / sxx;
    let intercept = mean_y - dimension * mean_x;
    let ss_res: f64 = xs
        .iter()
        .zip(&ys)
        .map(|(x, y)| (y - dimension * x - intercept).powi(2))
        .sum();
    let ss_tot: f64 = ys.iter().map(|y| (y - mean_y).powi(2)).sum();
    let r_squared = match (ss_tot <= 0.0, ss_res <= 0.0) {
        (true, true) => 1.0,
        (true, false) => 0.0,
        _ => 1.0 - ss_res / ss_tot,
    };
    ensure(dimension.is_finite() && intercept.is_finite())?;
    // A planar set's box-counting dimension lies in
    // [0, 2]; a regression slope outside it is an
    // artefact of the chosen scales, not a dimension
    // (proof round 15).
    ensure((-1.0e-6..=2.0 + 1.0e-6).contains(&dimension))?;
    Some(BoxCountReport {
        dimension,
        intercept,
        r_squared,
        counts,
    })
}

// Escape-time fractals and Newton basins

/// Which fractal: Julia fixes `c = re + i*im` and starts `z`
/// at the pixel; Mandelbrot/Burning Ship take `c` from the
/// pixel, `z0 = 0`; Newton is `z^3 - 1` basins.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FractalKind {
    Mandelbrot,
    Julia { re: f64, im: f64 },
    BurningShip,
    Newton,
}

/// Complex-plane view: centre, `span_re` width in complex
/// units (`> 0`; height from aspect), pixel dims, `max_iter`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FractalSpec {
    pub kind: FractalKind,
    pub center_re: f64,
    pub center_im: f64,
    pub span_re: f64,
    pub width: u32,
    pub height: u32,
    pub max_iter: u32,
}

impl FractalSpec {
    /// Within caps, incl. the `pixels * max_iter` work charge.
    pub fn is_valid(&self) -> bool {
        let julia_ok = match self.kind {
            FractalKind::Julia { re, im } => coord_ok(re, im, 1.0e6),
            _ => true,
        };
        let pixels = (self.width as usize).saturating_mul(self.height as usize);
        let work = pixels.saturating_mul(self.max_iter as usize);
        julia_ok
            && coord_ok(self.center_re, self.center_im, 1.0e6)
            && self.span_re.is_finite()
            && self.span_re > 0.0
            && self.span_re <= 1.0e6
            && valid_dims(self.width, self.height)
            && (1..=MAX_FRACTAL_ITER).contains(&self.max_iter)
            && work <= MAX_LEAP23_GEN_WORK
    }
    fn pixel_complex(&self, x: u32, y: u32) -> (f64, f64) {
        let span_im = self.span_re * self.height as f64 / self.width as f64;
        let re = self.center_re + ((x as f64 + 0.5) / self.width as f64 - 0.5) * self.span_re;
        let im = self.center_im + (0.5 - (y as f64 + 0.5) / self.height as f64) * span_im;
        (re, im)
    }
    fn build<T>(&self, mut f: impl FnMut(f64, f64) -> Option<T>) -> Option<Vec<T>> {
        let mut out = Vec::with_capacity(self.width as usize * self.height as usize);
        for y in 0..self.height {
            for x in 0..self.width {
                let (re, im) = self.pixel_complex(x, y);
                out.push(f(re, im)?);
            }
        }
        Some(out)
    }
}

/// One point's outcome. `iterations` counts map applications
/// until `|z| > 2` first holds (Mandelbrot `c = 2`: `z = 2`,
/// then `6`, so iteration 2), else `max_iter` and `interior`.
/// `smooth` is `n + 1 - log2(ln|z|)` clamped to `[0, max_iter]`,
/// or `max_iter` when interior.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EscapeOutcome {
    pub smooth: f64,
    pub iterations: u32,
    pub interior: bool,
}

/// Iterate one point: `(re, im)` is `c` (Mandelbrot/Burning
/// Ship) or starting `z` (Julia). Newton refused here.
pub fn escape_point(kind: FractalKind, re: f64, im: f64, max_iter: u32) -> Option<EscapeOutcome> {
    ensure(coord_ok(re, im, 1.0e6) && (1..=MAX_FRACTAL_ITER).contains(&max_iter))?;
    let (mut zr, mut zi, cr, ci) = match kind {
        FractalKind::Mandelbrot | FractalKind::BurningShip => (0.0, 0.0, re, im),
        FractalKind::Julia { re: jr, im: ji } => {
            ensure(coord_ok(jr, ji, 1.0e6))?;
            (re, im, jr, ji)
        }
        FractalKind::Newton => return None,
    };
    let smooth_at = |n: u32, zr: f64, zi: f64| -> f64 {
        let mag = (zr * zr + zi * zi).sqrt();
        let nu = n as f64 + 1.0 - mag.ln().max(1.0e-12).log2();
        if nu.is_finite() {
            nu.clamp(0.0, max_iter as f64)
        } else {
            n as f64
        }
    };
    if zr * zr + zi * zi > 4.0 {
        return Some(EscapeOutcome {
            smooth: smooth_at(0, zr, zi),
            iterations: 0,
            interior: false,
        });
    }
    for n in 1..=max_iter {
        let (ar, ai) = if matches!(kind, FractalKind::BurningShip) {
            (zr.abs(), zi.abs())
        } else {
            (zr, zi)
        };
        let next_r = ar * ar - ai * ai + cr;
        zi = 2.0 * ar * ai + ci;
        zr = next_r;
        if !zr.is_finite() || !zi.is_finite() || zr * zr + zi * zi > 4.0 {
            let smooth = smooth_at(n, zr, zi);
            return Some(EscapeOutcome {
                smooth,
                iterations: n,
                interior: false,
            });
        }
    }
    Some(EscapeOutcome {
        smooth: max_iter as f64,
        iterations: max_iter,
        interior: true,
    })
}

/// Smooth escape counts, row-major (`smooth` is `max_iter`
/// where `interior`).
#[derive(Clone, Debug, PartialEq)]
pub struct FractalField {
    pub width: u32,
    pub height: u32,
    pub max_iter: u32,
    pub smooth: Vec<f64>,
    pub interior: Vec<bool>,
}

impl FractalField {
    /// Lengths/values consistent (forged fields refused).
    pub fn is_valid(&self) -> bool {
        let pixels = self.width as usize * self.height as usize;
        let cap = self.max_iter as f64;
        valid_dims(self.width, self.height)
            && (1..=MAX_FRACTAL_ITER).contains(&self.max_iter)
            && self.smooth.len() == pixels
            && self.interior.len() == pixels
            && self
                .smooth
                .iter()
                .all(|v| v.is_finite() && *v >= 0.0 && *v <= cap)
            // Interior pixels carry smooth == max_iter by
            // construction; anything else is a forged field
            // fractal_stats would report on as real.
            && self
                .smooth
                .iter()
                .zip(&self.interior)
                .all(|(v, &inside)| !inside || (*v - cap).abs() <= 1.0e-9)
    }
}

/// Evaluate an escape field (Newton specs refused).
pub fn escape_field(spec: &FractalSpec) -> Option<FractalField> {
    ensure(spec.is_valid() && !matches!(spec.kind, FractalKind::Newton))?;
    let outcomes = spec.build(|re, im| escape_point(spec.kind, re, im, spec.max_iter))?;
    Some(FractalField {
        width: spec.width,
        height: spec.height,
        max_iter: spec.max_iter,
        smooth: outcomes.iter().map(|o| o.smooth).collect(),
        interior: outcomes.iter().map(|o| o.interior).collect(),
    })
}

/// Render with cyclic smooth colouring: palette stops
/// (`2..=`[`MAX_FRACTAL_PALETTE`]) interpolated over a cycle of
/// [`FRACTAL_PALETTE_CYCLE`] iterations; interior is flat.
pub fn render_fractal(spec: &FractalSpec, palette: &[u32], interior: u32) -> Option<Canvas> {
    ensure(palette.len() >= 2 && palette.len() <= MAX_FRACTAL_PALETTE)?;
    let field = escape_field(spec)?;
    let mut canvas = new_canvas(spec.width, spec.height, interior)?;
    let stops = palette.len() as f64;
    for (i, pixel) in canvas.pixels.iter_mut().enumerate() {
        if !field.interior[i] {
            let pos = (field.smooth[i] / FRACTAL_PALETTE_CYCLE).rem_euclid(1.0) * stops;
            let idx = (pos.floor() as usize) % palette.len();
            let next = palette[(idx + 1) % palette.len()];
            *pixel = lerp_argb(palette[idx], next, pos.fract());
        }
    }
    Some(canvas)
}

/// Escape-field summary: `histogram` is 16 buckets of escaped
/// smooth counts over `[0, max_iter]`; mean/max are over
/// escaped pixels (0 when none).
#[derive(Clone, Debug, PartialEq)]
pub struct FractalStats {
    pub interior_fraction: f64,
    pub mean_smooth_escaped: f64,
    pub max_smooth: f64,
    pub histogram: Vec<u32>,
}

/// Compute [`FractalStats`], re-validating the field first.
pub fn fractal_stats(field: &FractalField) -> Option<FractalStats> {
    ensure(field.is_valid())?;
    let mut histogram = vec![0u32; 16];
    let (mut interior, mut escaped, mut sum, mut max_smooth) = (0usize, 0usize, 0.0f64, 0.0f64);
    for (i, &value) in field.smooth.iter().enumerate() {
        if field.interior[i] {
            interior += 1;
        } else {
            escaped += 1;
            sum += value;
            max_smooth = max_smooth.max(value);
            let bucket = ((value / field.max_iter as f64) * 16.0) as usize;
            histogram[bucket.min(15)] += 1;
        }
    }
    let mean_smooth_escaped = if escaped == 0 {
        0.0
    } else {
        sum / escaped as f64
    };
    let interior_fraction = interior as f64 / field.smooth.len() as f64;
    Some(FractalStats {
        interior_fraction,
        mean_smooth_escaped,
        max_smooth,
        histogram,
    })
}

/// Newton outcome: `root` 0/1/2 for `1`, `e^(2pi i/3)`,
/// `e^(4pi i/3)`, or 255 unconverged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewtonOutcome {
    pub root: u8,
    pub iterations: u32,
}

/// Newton-iterate `z -= (z^3 - 1) / (3 z^2)` from `(re, im)`
/// until `|z^3 - 1| < 1e-9`, cap, singularity, or divergence.
pub fn newton_point(re: f64, im: f64, max_iter: u32) -> Option<NewtonOutcome> {
    ensure(coord_ok(re, im, 1.0e6) && (1..=MAX_FRACTAL_ITER).contains(&max_iter))?;
    let h = 0.866_025_403_784_438_6; // sqrt(3) / 2
    let roots = [(1.0, 0.0), (-0.5, h), (-0.5, -h)];
    let out = |root, iterations| Some(NewtonOutcome { root, iterations });
    let (mut zr, mut zi) = (re, im);
    for n in 0..=max_iter {
        let (z2r, z2i) = (zr * zr - zi * zi, 2.0 * zr * zi);
        let (fr, fi) = (z2r * zr - z2i * zi - 1.0, z2r * zi + z2i * zr);
        if fr * fr + fi * fi < 1.0e-18 {
            let dist = |i: usize| (zr - roots[i].0).powi(2) + (zi - roots[i].1).powi(2);
            let root = (0..3)
                .min_by(|&a, &b| dist(a).total_cmp(&dist(b)))
                .unwrap_or(0) as u8;
            return out(root, n);
        }
        if n == max_iter {
            break;
        }
        let (dr, di) = (3.0 * z2r, 3.0 * z2i);
        let denom = dr * dr + di * di;
        if !denom.is_finite() || denom < 1.0e-300 {
            return out(255, n);
        }
        zr -= (fr * dr + fi * di) / denom;
        zi -= (fi * dr - fr * di) / denom;
        if !coord_ok(zr, zi, 1.0e6) {
            return out(255, n + 1);
        }
    }
    out(255, max_iter)
}

/// Newton basins, row-major: `roots` per pixel (0/1/2/255)
/// and `iterations` taken.
#[derive(Clone, Debug, PartialEq)]
pub struct NewtonField {
    pub width: u32,
    pub height: u32,
    pub roots: Vec<u8>,
    pub iterations: Vec<u32>,
}

impl NewtonField {
    /// Lengths/root values consistent (forged fields refused).
    pub fn is_valid(&self) -> bool {
        let pixels = self.width as usize * self.height as usize;
        valid_dims(self.width, self.height)
            && self.roots.len() == pixels
            && self.iterations.len() == pixels
            && self.roots.iter().all(|&r| r <= 2 || r == 255)
    }
}

/// Evaluate a Newton field (spec kind must be Newton).
pub fn newton_field(spec: &FractalSpec) -> Option<NewtonField> {
    ensure(spec.is_valid() && matches!(spec.kind, FractalKind::Newton))?;
    let outcomes = spec.build(|re, im| newton_point(re, im, spec.max_iter))?;
    Some(NewtonField {
        width: spec.width,
        height: spec.height,
        roots: outcomes.iter().map(|o| o.root).collect(),
        iterations: outcomes.iter().map(|o| o.iterations).collect(),
    })
}

/// Render Newton basins: colour per root, darkened toward
/// black with iterations; unconverged flat.
pub fn render_newton(spec: &FractalSpec, colours: [u32; 3], unconverged: u32) -> Option<Canvas> {
    let field = newton_field(spec)?;
    let mut canvas = new_canvas(spec.width, spec.height, unconverged)?;
    for (i, pixel) in canvas.pixels.iter_mut().enumerate() {
        if field.roots[i] <= 2 {
            let shade = 1.0 / (1.0 + field.iterations[i] as f64 * 0.08);
            *pixel = lerp_argb(0xFF00_0000, colours[field.roots[i] as usize], shade);
        }
    }
    Some(canvas)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }
    fn spec(kind: FractalKind) -> FractalSpec {
        FractalSpec {
            kind,
            center_re: -0.5,
            center_im: 0.0,
            span_re: 3.0,
            width: 64,
            height: 48,
            max_iter: 100,
        }
    }
    fn ls(axiom: &str, rules: Vec<(char, &str)>, angle_deg: f64) -> LSystem {
        let rules = rules.into_iter().map(|(s, r)| (s, r.to_string())).collect();
        LSystem {
            axiom: axiom.into(),
            rules,
            angle_deg,
        }
    }

    #[test]
    fn lsystem_expansion_and_refusals() {
        let koch = koch_curve().system;
        assert_eq!(koch.expand(0).unwrap(), "F");
        assert_eq!(koch.expand(2).unwrap().matches('F').count(), 16);
        let copy = ls("FX", vec![('F', "FF")], 90.0);
        assert_eq!(copy.expand(2).unwrap(), "FFFFX"); // X copies through
        assert!(ls("F", vec![('F', "F"), ('F', "FF")], 0.0)
            .expand(1)
            .is_none());
        assert!(LSystem {
            angle_deg: f64::NAN,
            ..copy.clone()
        }
        .expand(1)
        .is_none());
        assert!(copy.expand(MAX_LSYSTEM_ITERATIONS + 1).is_none());
        let doubling = ls("F", vec![('F', "FF")], 0.0);
        assert!(doubling.expand(20).is_none()); // 2^20 chars exceeds the cap
        assert_eq!(doubling.expand(19).unwrap().len(), 524_288);
        // Stochastic: deterministic given the seed.

        let sys = StochasticLSystem {
            axiom: "A".into(),
            rules: vec![('A', vec![(3.0, "A[+A]".into()), (1.0, "AA".into())])],
            angle_deg: 30.0,
        };
        let first = sys.expand_stochastic(6, 42).unwrap();
        assert_eq!(first, sys.expand_stochastic(6, 42).unwrap());
        assert!(first.len() > 10);
        for weight in [0.0, f64::INFINITY, -1.0] {
            let bad = StochasticLSystem {
                rules: vec![('A', vec![(weight, "A".into())])],
                ..sys.clone()
            };
            assert!(bad.expand_stochastic(1, 1).is_none());
        }
    }

    #[test]
    fn turtle_walk_brackets_and_refusals() {
        let spec = TurtleSpec::new(1.0, 90.0);
        let d = interpret("F+F", &spec).unwrap(); // '+' left: east, then north
        assert_eq!(d.segments.len(), 2);
        assert!(approx(d.end.0, 1.0, 1e-9) && approx(d.end.1, -1.0, 1e-9));
        let d = interpret("F[+F]fF|F", &spec).unwrap();
        assert_eq!((d.draw_count, d.move_count, d.max_depth), (4, 1, 1));
        assert!(approx(d.segments[1].width, 0.8, 1e-12)); // decayed at depth 1
        assert!(interpret("F]", &spec).is_none());
        assert!(interpret("F[F", &spec).is_none());
        assert!(interpret("F", &TurtleSpec::new(0.0, 90.0)).is_none());
        assert!(interpret(
            "F",
            &TurtleSpec {
                draw_symbols: vec!['+'],
                ..spec.clone()
            }
        )
        .is_none());
        assert!(interpret(&"[".repeat((MAX_TURTLE_DEPTH + 1) as usize), &spec).is_none());
    }

    #[test]
    fn preset_segment_counts_and_rendering() {
        for preset in lsystem_presets() {
            assert!(preset.is_valid(), "{}", preset.name);
            assert!(
                !preset.drawing(1.0).unwrap().segments.is_empty(),
                "{}",
                preset.name
            );
            let canvas = preset
                .render(1.0, 96, 96, 0xFF00_0000, 0xFFFF_FFFF)
                .unwrap();
            assert!(
                canvas.pixels.iter().any(|&p| p == 0xFFFF_FFFF),
                "{}",
                preset.name
            );
        }
        let count = |p: LSystemPreset| p.drawing(1.0).unwrap().segments.len();
        assert_eq!(count(koch_curve()), 256); // 4^4
        assert_eq!(count(dragon_curve()), 1024); // 2^10
        assert_eq!(count(hilbert_curve()), 1023); // 4^5 - 1
        assert_eq!(count(levy_c_curve()), 1024); // 2^10
        assert_eq!(count(sierpinski_arrowhead()), 729); // 3^6
        assert_eq!(count(binary_tree()), 576); // 2^7 + 7 * 2^6
        let snow = koch_snowflake().drawing(1.0).unwrap();
        assert_eq!(snow.segments.len(), 768); // 3 * 4^4
        assert!(approx(snow.end.0, 0.0, 1e-6) && approx(snow.end.1, 0.0, 1e-6)); // closed
        let plant = fractal_plant().drawing(1.0).unwrap();
        assert!(plant.segments.len() > 100 && plant.max_depth >= 3 && plant.bounds.1 < 0.0);
        let points: Vec<(f64, f64)> = plant.segments.iter().map(|s| (s.x1, s.y1)).collect();
        let dim = box_counting_dimension(&points, &[4, 8, 16, 32, 64])
            .unwrap()
            .dimension;
        assert!((1.0..2.0).contains(&dim), "plant dimension {dim}");
        // Forged drawings are refused at render time.
        let mut d = koch_curve().drawing(1.0).unwrap();
        assert!(render_turtle_shaded(&d, 64, 64, 0, 0xFF00_0000, 0xFFFF_FFFF).is_some());
        d.bounds = (0.0, 0.0, 0.0, 0.0); // no longer contains the segments
        assert!(render_turtle(&d, 64, 64, 0, 0xFFFF_FFFF).is_none());
        let mut d = koch_curve().drawing(1.0).unwrap();
        d.segments[0].x2 = f64::NAN;
        assert!(render_turtle(&d, 64, 64, 0, 0xFFFF_FFFF).is_none());
        assert!(render_turtle(&koch_curve().drawing(1.0).unwrap(), 0, 64, 0, 0).is_none());
    }

    #[test]
    fn ifs_presets_and_refusals() {
        let fern = chaos_game(&barnsley_fern(), 20_000, 7, 20).unwrap();
        assert_eq!(fern, chaos_game(&barnsley_fern(), 20_000, 7, 20).unwrap());
        let (min_x, min_y, max_x, max_y) = point_bounds(&fern).unwrap();
        assert!(min_x > -3.0 && max_x < 3.0 && min_y >= 0.0 && max_y < 10.5);
        for preset in [sierpinski_ifs(), fractal_tree_ifs(), spiral_ifs()] {
            let points = chaos_game(&preset, 5_000, 3, 20).unwrap();
            let bounds = point_bounds(&points).unwrap();
            assert!(bounds.2 > bounds.0 && bounds.3 > bounds.1);
            let canvas = render_points_density(&points, 64, 64, 0xFF00_0000, 0xFF00_FF00).unwrap();
            assert!(canvas.pixels.iter().any(|&p| p != 0xFF00_0000));
        }
        let (x, y) = affine_from_trs(1.0, 2.0, 90.0, 1.0, 1.0, 1.0)
            .unwrap()
            .apply(1.0, 0.0);
        assert!(approx(x, 1.0, 1e-9) && approx(y, 3.0, 1e-9));
        assert!(affine_from_trs(0.0, 0.0, f64::NAN, 1.0, 1.0, 1.0).is_none());
        assert!(chaos_game(&[trs(0.0, 0.0, 0.0, 0.5, 0.5, 0.0)], 10, 1, 0).is_none());
        assert!(chaos_game(&[trs(1.0, 0.0, 0.0, 2.0, 2.0, 1.0)], 100, 1, 0).is_none());
        assert!(chaos_game(&barnsley_fern(), MAX_IFS_POINTS + 1, 1, 0).is_none());
        assert!(render_points_density(&[(f64::NAN, 0.0)], 8, 8, 0, 0).is_none());
    }

    #[test]
    fn box_counting_known_dimensions() {
        let points = chaos_game(&sierpinski_ifs(), 60_000, 42, 20).unwrap();
        let report = box_counting_dimension(&points, &[4, 8, 16, 32, 64, 128]).unwrap();
        assert!(
            approx(report.dimension, 1.585, 0.15),
            "sierpinski {}",
            report.dimension
        );
        assert!(report.r_squared > 0.98);
        let line: Vec<(f64, f64)> = (0..=10_000)
            .map(|i| (i as f64 / 10_000.0, i as f64 / 10_000.0))
            .collect();
        let report = box_counting_dimension(&line, &[4, 8, 16, 32, 64, 128]).unwrap();
        assert!(
            approx(report.dimension, 1.0, 0.05),
            "line {}",
            report.dimension
        );
        let mut square = Vec::new();
        for i in 0..200 {
            for j in 0..200 {
                square.push((i as f64 / 199.0, j as f64 / 199.0));
            }
        }
        let report = box_counting_dimension(&square, &[4, 8, 16, 32, 64]).unwrap();
        assert!(
            approx(report.dimension, 2.0, 0.1),
            "square {}",
            report.dimension
        );
        assert!(box_counting_dimension(&line, &[8, 4]).is_none()); // not increasing
        assert!(box_counting_dimension(&[(0.0, 0.0)], &[2, 4]).is_none());
        assert!(box_counting_dimension(&line, &[2]).is_none());
    }

    #[test]
    fn fractal_known_points() {
        let m = FractalKind::Mandelbrot;
        assert!(escape_point(m, 0.0, 0.0, 100).unwrap().interior);
        assert!(escape_point(m, -1.0, 0.0, 100).unwrap().interior); // period 2
        let escaped = escape_point(m, 2.0, 0.0, 100).unwrap(); // z = 2, then 6
        assert!(!escaped.interior && escaped.iterations == 2);
        assert!((1.0..3.0).contains(&escaped.smooth));
        let julia = FractalKind::Julia { re: 0.0, im: 0.0 }; // unit disc
        assert!(escape_point(julia, 0.5, 0.0, 100).unwrap().interior);
        assert!(!escape_point(julia, 2.0, 0.0, 100).unwrap().interior);
        assert!(
            escape_point(FractalKind::BurningShip, 0.0, 0.0, 100)
                .unwrap()
                .interior
        );
        assert!(
            !escape_point(FractalKind::BurningShip, 2.0, 0.0, 100)
                .unwrap()
                .interior
        );
        let s = |c: f64| escape_point(m, c, 0.0, 200).unwrap().smooth;
        assert!(s(0.5) > s(1.0) && s(1.0) > s(2.0)); // falls moving away
        assert_eq!(newton_point(1.1, 0.1, 50).unwrap().root, 0);
        assert_eq!(newton_point(-0.6, 0.9, 50).unwrap().root, 1);
        assert_eq!(newton_point(-0.6, -0.9, 50).unwrap().root, 2);
        assert_eq!(newton_point(0.0, 0.0, 50).unwrap().root, 255); // singular
        assert!(escape_point(FractalKind::Newton, 0.0, 0.0, 10).is_none());
        assert!(escape_point(m, f64::NAN, 0.0, 10).is_none());
    }

    #[test]
    fn fractal_fields_render_stats_and_hostile_specs() {
        let field = escape_field(&spec(FractalKind::Mandelbrot)).unwrap();
        assert!(field.is_valid());
        let stats = fractal_stats(&field).unwrap();
        assert!((0.05..0.95).contains(&stats.interior_fraction));
        let escaped = field.interior.iter().filter(|&&i| !i).count() as u32;
        assert_eq!(stats.histogram.iter().sum::<u32>(), escaped);
        assert!(stats.mean_smooth_escaped > 0.0 && stats.max_smooth >= stats.mean_smooth_escaped);
        let palette = [0xFF00_0040, 0xFF00_80FF, 0xFFFF_FFFF, 0xFFFF_8000];
        let canvas = render_fractal(&spec(FractalKind::Mandelbrot), &palette, 0xFF00_0000).unwrap();
        assert!(canvas.pixels.iter().any(|&p| p == 0xFF00_0000)); // interior
        assert!(canvas.pixels.iter().any(|&p| p != 0xFF00_0000)); // escaped
        assert!(render_fractal(&spec(FractalKind::Mandelbrot), &[0], 0).is_none());
        let newton = newton_field(&spec(FractalKind::Newton)).unwrap();
        assert!(newton.is_valid() && [0u8, 1, 2].iter().all(|r| newton.roots.contains(r)));
        let colours: [u32; 3] = palette[..3].try_into().unwrap();
        assert!(render_newton(&spec(FractalKind::Newton), colours, 0).is_some());
        assert!(escape_field(&spec(FractalKind::Newton)).is_none());
        assert!(newton_field(&spec(FractalKind::Mandelbrot)).is_none());
        for hostile in [
            FractalSpec {
                center_re: f64::NAN,
                ..spec(FractalKind::Mandelbrot)
            },
            FractalSpec {
                span_re: 0.0,
                ..spec(FractalKind::Mandelbrot)
            },
            FractalSpec {
                max_iter: 0,
                ..spec(FractalKind::Mandelbrot)
            },
            FractalSpec {
                width: 8_192,
                height: 8_192,
                ..spec(FractalKind::Mandelbrot)
            },
            FractalSpec {
                width: 2_048,
                height: 2_048,
                max_iter: 1_000,
                ..spec(FractalKind::Mandelbrot)
            },
        ] {
            assert!(escape_field(&hostile).is_none());
        }
        let mut forged = field.clone();
        forged.smooth.pop();
        assert!(fractal_stats(&forged).is_none());
        let mut forged = field;
        forged.smooth[0] = f64::INFINITY;
        assert!(fractal_stats(&forged).is_none());
    }
}
