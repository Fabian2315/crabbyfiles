//! Proof round 12: hostile-input / false-ready depth.
//!
//! Invariants pinned here (same family as rounds 1-11):
//! - derived scores are recomputed, not trusted (forensic
//!   suspicion), and no-evidence is not maximum suspicion
//!   (flat-canvas double-quantisation);
//! - forged pub-field structs are validated against their
//!   defining invariants (QR function modules vs claimed
//!   version/level/mask, CAM16 q/m/s vs j/c, PCA unit/
//!   orthogonal components and eigenvalue ratios, CMYK
//!   opaque-grey plates);
//! - caps refuse instead of silently truncating/dropping
//!   (agent contrast palette, settings recents with an
//!   invalid or case-variant entry, stochastic L-system
//!   symbol visits, zero-alpha stroke attempts);
//! - alpha-0 stored RGB never surfaces (palette analysis),
//!   and contradictory inputs do not fabricate answers
//!   (histogram percentile counted vs bins, MLS f32
//!   overflow, GrabCut undecided trimap);
//! - names/templates/attributes that would render or
//!   write different art than they claim are refused or
//!   skipped-and-counted (batch template output, bad
//!   input extension, SVG clip/mask/filter/dash/fill-rule);
//! - permission gates cover counts as well as content
//!   (audit_dropped), and explicit CLI values are strict
//!   (--view, duplicate boolean flags).

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::analyze::{plan_batch, BatchInput};
    use crate::atlas::{render_atlas, AtlasPlan, PlacedSprite, MAX_SPRITES};
    use crate::canonical::parse_canonical_f32;
    use crate::canvas::Canvas;
    use crate::canvas::SelectionTransform;
    use crate::cmyk::{merge_channels, proof, InkCoverage, Separations};
    use crate::document::Selection;
    use crate::imaging::{analyze_palette, histogram_percentile, nearest_palette_color};
    use crate::leap14::{grabcut, TrimapLabel};
    use crate::leap18::{
        double_quantization_score, forensic_report, forensic_suspicion, ForensicReport,
    };
    use crate::leap20::PcaModel;
    use crate::leap22::{qr_encode, qr_render, qr_report, QrCode, QrLevel};
    use crate::leap22_geo::{mls_deform_point, MlsKind};
    use crate::leap23::{delta_e_cam16_ucs, hue_quadrature, Cam16};
    use crate::leap23_gen::StochasticLSystem;
    use crate::paint_ops::{stroke_dynamic, BrushDynamics, StrokePoint};
    use crate::svg::parse_svg;
    use crate::warp_mesh::displacement_map;

    fn input(name: &str) -> BatchInput {
        BatchInput {
            name: name.to_string(),
            width: 10,
            height: 10,
        }
    }

    #[test]
    fn proof12_audit_dropped_is_read_gated_and_listed() {
        // audit() was read-gated in round 11, but
        // audit_dropped() still leaked how much audit
        // history exists to a caller without can_read,
        // and neither verb appeared in actions().
        let mut api = AgentApi::new(
            Canvas::new(2, 2, 0xff00_0000),
            AgentPermissions {
                can_read: false,
                can_control: true,
                require_confirmation: false,
            },
        );
        for i in 0..1030 {
            let colour = if i % 2 == 0 { 0xffff_ffff } else { 0xff00_0000 };
            api.clear(colour, true, i).unwrap();
        }
        assert_eq!(api.audit_dropped(), 0, "dropped count leaked without read");
        assert!(api.audit().is_empty());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"audit"), "audit verb unlisted: {names:?}");
        assert!(
            names.contains(&"audit_dropped"),
            "audit_dropped verb unlisted: {names:?}"
        );
        let audit_action = api
            .actions()
            .into_iter()
            .find(|a| a.name == "audit")
            .unwrap();
        assert!(!audit_action.allowed, "audit listed allowed without read");
        api.permissions.can_read = true;
        assert!(
            api.audit_dropped() > 0,
            "real dropped count hidden from reader"
        );
    }

    #[test]
    fn proof12_agent_contrast_audit_refuses_over_cap_palette() {
        // The agent verb returned an Ok audit computed
        // over only the first 256 colours of a larger
        // palette: counts/total_pairs described a palette
        // the caller did not supply.
        let api = AgentApi::new(Canvas::new(2, 2, 0xff00_0000), AgentPermissions::default());
        let palette: Vec<u32> = (0..257).map(|i| 0xff00_0000 | i).collect();
        assert!(
            api.contrast_audit(&palette).is_err(),
            "over-cap palette silently truncated"
        );
        assert!(api.contrast_audit(&palette[..256]).is_ok());
    }

    #[test]
    fn proof12_cmyk_forged_plates_refuse() {
        // proof()/merge_channels() read only the blue
        // channel (and proof alpha-weights while merge
        // ignores alpha), so a forged non-grey or
        // non-opaque plate silently became a different
        // ink/channel value instead of refusing.
        let grey = |v: u32| Canvas::new(1, 1, 0xff00_0000 | (v << 16) | (v << 8) | v);
        // Honest coverage for the good fixture below
        // (proof25: proof() validates coverage against the
        // plates; the forged fixtures still refuse on
        // plate shape first).
        let coverage = InkCoverage {
            mean: [1.0, 0.0, 0.0, 0.0],
            max: [1.0, 0.0, 0.0, 0.0],
            mean_total: 1.0,
            max_total: 1.0,
            over_limit_fraction: 0.0,
        };
        let good = Separations {
            c: grey(255),
            m: grey(0),
            y: grey(0),
            k: grey(0),
            coverage,
        };
        assert_eq!(proof(&good).unwrap().pixels[0], 0xff00_ffff);
        // Red plate: blue channel says "no cyan ink".
        let red_plate = Separations {
            c: Canvas::new(1, 1, 0xffff_0000),
            ..Separations {
                c: grey(0),
                m: grey(0),
                y: grey(0),
                k: grey(0),
                coverage,
            }
        };
        assert!(
            proof(&red_plate).is_none(),
            "non-grey plate proofed by blue only"
        );
        // Transparent plate with stored white RGB.
        let ghost = Separations {
            c: Canvas::new(1, 1, 0x00ff_ffff),
            m: grey(0),
            y: grey(0),
            k: grey(0),
            coverage,
        };
        assert!(proof(&ghost).is_none(), "non-opaque plate proofed");
        let plates = [Canvas::new(1, 1, 0xffff_0000), grey(0), grey(0), grey(255)];
        assert!(
            merge_channels(&plates).is_none(),
            "non-grey channel plate merged by blue only"
        );
        let plates = [grey(255), grey(0), grey(0), grey(255)];
        assert_eq!(merge_channels(&plates).unwrap().pixels[0], 0xffff_0000);
    }

    #[test]
    fn proof12_palette_analysis_alpha0_has_no_colour() {
        // analyze_palette/nearest_palette_color treated
        // alpha-0 stored RGB as a real colour (access::
        // canonical and palette swatches treat it as
        // black): a transparent red analysed as red and
        // could be returned as the nearest colour.
        let report = analyze_palette(&[0x00ff_0000, 0xff00_0000]).unwrap();
        assert_eq!(report.min_delta_e, 0.0, "transparent red analysed as red");
        assert_eq!(report.max_delta_e, 0.0);
        let (colour, dist) =
            nearest_palette_color(0xff00_0000, &[0x00ff_0000, 0xffff_ffff]).unwrap();
        assert_eq!(colour, 0xff00_0000, "transparent entry returned as-is");
        assert_eq!(dist, 0.0);
        // A transparent probe is black too, not its RGB.
        let (colour, dist) =
            nearest_palette_color(0x00ff_0000, &[0xffff_0000, 0xff00_0000]).unwrap();
        assert_eq!(colour, 0xff00_0000);
        assert_eq!(dist, 0.0);
    }

    #[test]
    fn proof12_histogram_percentile_contradictory_counted() {
        // bins and `counted` disagreeing fabricated a
        // percentile (255) no bin reached, or cut the
        // distribution short. The bins are the data.
        let mut bins = [0u32; 256];
        bins[10] = 5;
        assert_eq!(histogram_percentile(&bins, 1000, 0.5), 10);
        assert_eq!(histogram_percentile(&bins, 1, 1.0), 10);
        assert_eq!(histogram_percentile(&[0u32; 256], 1000, 0.5), 0);
        // Consistent inputs keep their meaning.
        assert_eq!(histogram_percentile(&bins, 5, 0.5), 10);
    }

    #[test]
    fn proof12_batch_template_hostile_output_names() {
        // Template literal text reached output names
        // unchecked: control/format characters, dot-only
        // stems and >255-byte names planned as ok, and
        // non-ASCII case collisions (Ä/ä) were missed by
        // the ASCII-only collision key.
        for template in ["a\u{202e}b", "a\nb", "a\u{0}b", ".", ".."] {
            let plan = plan_batch(&[input("cat.png")], &[], template);
            assert_eq!(plan.ok, 0, "template {template:?} planned ok");
            assert!(plan.items[0].error.is_some(), "template {template:?}");
        }
        let long = "é".repeat(200);
        let plan = plan_batch(&[input("cat.png")], &[], &long);
        assert_eq!(plan.ok, 0, "over-255-byte output name planned ok");
        let plan = plan_batch(&[input("Ä.png"), input("ä.png")], &[], "{name}");
        assert_eq!(plan.ok, 1, "unicode case collision missed: {plan:?}");
        assert_eq!(plan.failed, 1);
        assert_eq!(plan.collisions.len(), 1);
        // Ordinary templates still plan.
        let plan = plan_batch(&[input("cat.png")], &[], "{name}-{index}");
        assert_eq!(plan.ok, 1);
        assert_eq!(plan.items[0].output_name, "cat-1.png");
    }

    #[test]
    fn proof12_batch_bad_input_extension_not_relabelled_png() {
        // An input whose extension is present but invalid
        // (spaces, over-long, trailing dot) was silently
        // relabelled .png in the plan, so execution would
        // write a different format than the name claims.
        for name in [
            "photo.p ng",
            "photo.123456789",
            "photo.",
            "photo.p\u{202e}ng",
        ] {
            let plan = plan_batch(&[input(name)], &[], "{name}");
            assert_eq!(plan.ok, 0, "{name:?} relabelled: {plan:?}");
            assert!(plan.items[0].error.is_some(), "{name:?}");
        }
        // No extension at all keeps the documented png
        // default, and a real extension is kept.
        assert_eq!(plan_batch(&[input("photo")], &[], "{name}").ok, 1);
        let plan = plan_batch(&[input("photo.JPG")], &[], "{name}");
        assert_eq!(plan.items[0].output_name, "photo.jpg");
    }
    #[test]
    fn proof12_stochastic_lsystem_work_is_charged() {
        // The weight total was recomputed per symbol per
        // iteration: a stable ~250k-char string with 64
        // alternatives over 40 iterations did ~6e8
        // uncharged adds (the deterministic expander was
        // fixed for this shape in round 6). Over-budget
        // work refuses instead of running.
        let system = StochasticLSystem {
            axiom: "B".repeat(1024),
            rules: vec![
                ('B', vec![(1.0, "A".repeat(244))]),
                ('A', (0..64).map(|_| (1.0, "A".to_string())).collect()),
            ],
            angle_deg: 90.0,
        };
        assert!(
            system.expand_stochastic(40, 1).is_none(),
            "unbounded stochastic expansion work accepted"
        );
        // Ordinary expansions still work and are seeded.
        let small = StochasticLSystem {
            axiom: "A".to_string(),
            rules: vec![('A', vec![(1.0, "AB".to_string()), (1.0, "BA".to_string())])],
            angle_deg: 90.0,
        };
        assert_eq!(small.expand_stochastic(3, 7), small.expand_stochastic(3, 7));
        assert!(small.expand_stochastic(3, 7).is_some());
    }

    #[test]
    fn proof12_flat_canvas_no_double_quant_suspicion() {
        // A flat canvas scored maximum double-quantisation
        // suspicion: the only occupied AC bin is the zero
        // bin, whose log-histogram second difference is
        // huge. No AC spread is no evidence, not proof.
        let flat = Canvas::new(64, 64, 0xff80_8080);
        assert_eq!(double_quantization_score(&flat), Some(0.0));
        let report = forensic_report(&flat).unwrap();
        assert_eq!(report.double_quant_score, 0.0);
        assert_eq!(report.suspicion, 0.0, "flat canvas suspicious: {report:?}");
    }

    #[test]
    fn proof12_forensic_suspicion_recomputed_not_trusted() {
        // forensic_suspicion range-checked fields but
        // trusted the stored derived score: zero signals
        // with suspicion 1.0 (and vice versa) validated.
        let clean = ForensicReport {
            noise_outlier_fraction: 0.0,
            noise_max_abs_z: 0.0,
            blockiness_ratio: 1.0,
            error_level_mean: 0.0,
            copy_move_pairs: 0,
            double_quant_score: 0.0,
            suspicion: 1.0,
        };
        assert!(
            forensic_suspicion(&clean).is_none(),
            "forged suspicion trusted"
        );
        let maxed = ForensicReport {
            noise_outlier_fraction: 1.0,
            blockiness_ratio: 2.5,
            copy_move_pairs: 8,
            double_quant_score: 1.0,
            suspicion: 0.0,
            ..clean
        };
        assert!(
            forensic_suspicion(&maxed).is_none(),
            "forged zero suspicion trusted"
        );
        let honest = ForensicReport {
            suspicion: 0.0,
            ..clean
        };
        assert_eq!(forensic_suspicion(&honest), Some(0.0));
    }

    #[test]
    fn proof12_forged_qr_symbol_refuses() {
        // qr_render/qr_report checked geometry only: an
        // all-white "symbol" with mask 99 rendered, and
        // with mask 0 reported capacity/penalty despite
        // having no finder/timing/format modules.
        let forged = QrCode {
            version: 1,
            level: QrLevel::L,
            mask: 99,
            size: 21,
            modules: vec![false; 441],
        };
        assert!(qr_render(&forged, 1, 4).is_none(), "mask 99 rendered");
        let forged = QrCode { mask: 0, ..forged };
        assert!(qr_render(&forged, 1, 4).is_none(), "blank symbol rendered");
        assert!(qr_report(&forged).is_none(), "blank symbol reported");
        // A real symbol renders/reports; flipping one
        // finder module or the dark module refuses, and
        // relabelling the mask refuses (format bits lie).
        let real = qr_encode(b"HELLO", QrLevel::M).unwrap();
        assert!(qr_render(&real, 2, 4).is_some());
        assert!(qr_report(&real).is_some());
        let mut broken = real.clone();
        broken.modules[0] = !broken.modules[0];
        assert!(qr_render(&broken, 1, 4).is_none(), "broken finder rendered");
        let mut relabelled = real.clone();
        relabelled.mask = (real.mask + 1) % 8;
        assert!(
            qr_report(&relabelled).is_none(),
            "mask/format mismatch reported"
        );
    }

    #[test]
    fn proof12_cam16_forged_correlates_refuse() {
        // validate() range-checked q/m/s without tying
        // them to j/c: chroma 10 vs 100 scored delta-E 0
        // because UCS reads only j/m/h.
        let hq = hue_quadrature(0.0).unwrap();
        let a = Cam16 {
            j: 50.0,
            c: 10.0,
            h: 0.0,
            q: 0.0,
            m: 5.0,
            s: 999.0,
            hue_quadrature: hq,
        };
        assert!(!a.validate(), "q=0/s=999 with j>0 validated");
        let b = Cam16 {
            c: 100.0,
            q: 9999.0,
            s: 0.0,
            ..a
        };
        assert!(!b.validate(), "s=0 with m>0 validated");
        assert!(delta_e_cam16_ucs(&a, &b).is_none());
    }

    #[test]
    fn proof12_pca_forged_model_refuses() {
        // Zero components and inverted variance ratios
        // validated: project() returned zeros and
        // components_for_variance lied about the split.
        let forged = PcaModel {
            mean: vec![0.0, 0.0],
            components: vec![vec![0.0, 0.0], vec![0.0, 0.0]],
            eigenvalues: vec![100.0, 0.0],
            explained_variance_ratio: vec![0.0, 1.0],
        };
        assert!(!forged.validate(), "zero components validated");
        assert!(forged.project(&[10.0, 0.0], 2).is_none());
        let inverted = PcaModel {
            components: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            ..forged.clone()
        };
        assert!(!inverted.validate(), "ratios contradict eigenvalues");
        let honest = PcaModel {
            explained_variance_ratio: vec![1.0, 0.0],
            ..inverted
        };
        assert!(honest.validate());
        assert_eq!(honest.components_for_variance(0.5), Some(1));
    }

    #[test]
    fn proof12_mls_deform_never_returns_infinite() {
        // The query point had no coordinate cap and the
        // f64 result was cast to f32 unchecked: a x2
        // affine map of (3e38, 0) returned Some((inf, 0)).
        let src = [(0.0, 0.0), (1.0, 0.0), (0.0, 1.0)];
        let dst = [(0.0, 0.0), (2.0, 0.0), (0.0, 2.0)];
        assert_eq!(
            mls_deform_point(&src, &dst, (3.0e38, 0.0), MlsKind::Affine, 1.0e-30),
            None
        );
        let (x, y) = mls_deform_point(&src, &dst, (0.25, 0.25), MlsKind::Affine, 1.0).unwrap();
        assert!(x.is_finite() && y.is_finite());
    }

    #[test]
    fn proof12_grabcut_undecided_trimap_not_all_foreground() {
        // An all-Unknown trimap (no seed at all) returned
        // all-foreground with energy 0.0: a perfect
        // segmentation of explicitly undecided pixels.
        let canvas = Canvas::new(8, 8, 0xff80_8080);
        let unknown = vec![TrimapLabel::Unknown; 64];
        assert!(grabcut(&canvas, &unknown, 2, 4, 50.0).is_none());
        let mut no_bg = vec![TrimapLabel::Unknown; 64];
        no_bg[0] = TrimapLabel::SureForeground;
        assert!(grabcut(&canvas, &no_bg, 2, 4, 50.0).is_none());
        // Fully decided trimaps still return as-is.
        let all_bg = vec![TrimapLabel::SureBackground; 64];
        let result = grabcut(&canvas, &all_bg, 2, 4, 50.0).unwrap();
        assert_eq!(result.foreground_count, 0);
    }
    #[test]
    fn proof12_stroke_zero_alpha_attempts_are_charged() {
        // Zero-alpha stamps returned before either budget
        // was charged, so a hostile point list could walk
        // the stamp grid unboundedly (1M segments crossing
        // the canvas) while laying nothing, then paint at
        // the end as if the work were free. Attempts are
        // charged; over-budget strokes refuse whole.
        let mut canvas = Canvas::new(64, 64, 0xffff_ffff);
        let before = canvas.pixels.clone();
        let mut points: Vec<StrokePoint> = (0..10_000)
            .map(|i| StrokePoint {
                x: if i % 2 == 0 { 0.0 } else { 64.0 },
                y: 32.0,
                pressure: 0.0,
                dt_ms: 16.0,
            })
            .collect();
        points.push(StrokePoint {
            x: 32.0,
            y: 32.0,
            pressure: 1.0,
            dt_ms: 16.0,
        });
        let dynamics = BrushDynamics {
            radius: 0.5,
            spacing: 0.05,
            pressure_opacity: 1.0,
            ..BrushDynamics::default()
        };
        assert_eq!(
            stroke_dynamic(&mut canvas, &points, 0xff00_0000, dynamics),
            0,
            "zero-alpha attempt flood painted"
        );
        assert_eq!(canvas.pixels, before, "refused stroke mutated canvas");
        // Paint-then-flood: a painting prefix followed by a
        // zero-alpha attempt flood over budget must also
        // refuse whole — the prefix stamps are only planned,
        // never laid, when the attempt budget trips.
        let mut points: Vec<StrokePoint> = vec![
            StrokePoint {
                x: 0.0,
                y: 32.0,
                pressure: 1.0,
                dt_ms: 16.0,
            },
            StrokePoint {
                x: 64.0,
                y: 32.0,
                pressure: 1.0,
                dt_ms: 16.0,
            },
        ];
        points.extend((0..10_000).map(|i| StrokePoint {
            x: if i % 2 == 0 { 0.0 } else { 64.0 },
            y: 32.0,
            pressure: 0.0,
            dt_ms: 16.0,
        }));
        assert_eq!(
            stroke_dynamic(&mut canvas, &points, 0xff00_0000, dynamics),
            0,
            "paint-then-flood stroke was not refused whole"
        );
        assert_eq!(
            canvas.pixels, before,
            "paint-then-flood refusal mutated canvas"
        );
        // A transparent colour paints nothing, promptly.
        let dot = [StrokePoint {
            x: 32.0,
            y: 32.0,
            pressure: 1.0,
            dt_ms: 16.0,
        }];
        assert_eq!(
            stroke_dynamic(&mut canvas, &dot, 0x00ff_0000, BrushDynamics::default()),
            0
        );
        assert_eq!(canvas.pixels, before);
    }
    #[test]
    fn proof12_svg_rendering_attributes_suppress_shape() {
        // clip-path/mask/filter/stroke-dasharray (and an
        // explicit fill-rule other than the rasteriser's
        // even-odd) were silently ignored: the shape drew
        // unclipped/unmasked/undashed as if the attribute
        // were absent, instead of being skipped and
        // counted like transform/hidden presentation.
        for attr in [
            "clip-path=\"url(#c)\"",
            "mask=\"url(#m)\"",
            "filter=\"url(#f)\"",
            "fill-rule=\"nonzero\"",
            "stroke-dasharray=\"4 2\"",
            "style=\"clip-path:url(#c)\"",
            "style=\"fill-rule:nonzero\"",
        ] {
            let text = format!(
                "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\">                 <rect x=\"1\" y=\"1\" width=\"8\" height=\"8\" {attr}/></svg>"
            );
            let doc = parse_svg(&text).unwrap();
            assert!(
                doc.shapes.is_empty() && doc.skipped_elements >= 1,
                "{attr} drawn as-is: {doc:?}"
            );
        }
        // Explicit no-ops and plain shapes still draw.
        for attr in ["clip-path=\"none\"", "fill-rule=\"evenodd\"", ""] {
            let text = format!(
                "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\">                 <rect x=\"1\" y=\"1\" width=\"8\" height=\"8\" {attr}/></svg>"
            );
            let doc = parse_svg(&text).unwrap();
            assert_eq!(doc.shapes.len(), 1, "{attr} suppressed a plain shape");
        }
        // A clipped group suppresses its subtree.
        let doc = parse_svg(
            "<svg viewBox=\"0 0 10 10\"><g clip-path=\"url(#c)\">             <rect x=\"1\" y=\"1\" width=\"8\" height=\"8\"/></g></svg>",
        )
        .unwrap();
        assert!(doc.shapes.is_empty(), "clipped group drawn: {doc:?}");
    }
    #[test]
    fn proof12_canonical_f32_respells_exactly() {
        // Shape-only checking accepted spellings Display
        // never emits, silently reinterpreting the value
        // (and smuggling -0 back via underflow).
        for bad in ["16777217", "0.10000000149011612", "3.4028235"] {
            assert_eq!(parse_canonical_f32(bad), None, "{bad} accepted");
        }
        // -1e-47 underflows to -0.0: not a spelling.
        let underflow = format!("-0.{}1", "0".repeat(46));
        assert_eq!(parse_canonical_f32(&underflow), None);
        for good in ["0", "0.5", "-0.5", "12.5", "16777216", "0.1"] {
            assert!(parse_canonical_f32(good).is_some(), "{good} refused");
        }
    }

    #[test]
    fn proof12_flood_fill_alpha0_is_one_colour() {
        // Stored RGB under alpha 0 split one visually
        // transparent region into per-RGB regions and
        // wrote back another non-canonical transparent.
        let mut canvas =
            Canvas::from_pixels(3, 1, vec![0x00ff_0000, 0x0000_ff00, 0x0000_00ff]).unwrap();
        assert_eq!(canvas.flood_fill(0, 0, 0x0012_3456, 0), 3);
        assert_eq!(canvas.pixels, vec![0, 0, 0]);
        let mut canvas =
            Canvas::from_pixels(3, 1, vec![0x00ff_0000, 0x0000_ff00, 0xffff_0000]).unwrap();
        assert_eq!(canvas.flood_fill(0, 0, 0xff00_00ff, 0), 2);
        assert_eq!(canvas.pixels[2], 0xffff_0000);
    }

    #[test]
    fn proof12_blur_pixelate_alpha0_output_canonical() {
        // Rounded alpha 0 with a non-zero alpha sum wrote
        // stored RGB under alpha 0.
        let mut pixels = vec![0u32; 9];
        pixels[4] = 0x01ff_ffff;
        let mut canvas = Canvas::from_pixels(3, 3, pixels).unwrap();
        canvas.blur();
        assert_eq!(canvas.pixels[4], 0, "blur manufactured alpha-0 RGB");
        let mut canvas = Canvas::from_pixels(2, 2, vec![0x01ff_ffff, 0, 0, 0]).unwrap();
        canvas.pixelate(2);
        assert_eq!(canvas.pixels, vec![0, 0, 0, 0], "pixelate alpha-0 RGB");
    }

    #[test]
    fn proof12_displacement_map_alpha0_neutral() {
        // A transparent map displaced at full strength
        // from raw channels; alpha-0 stored RGB drove
        // geometry. Alpha-0 must be neutral (128).
        let canvas = Canvas::from_pixels(
            4,
            1,
            vec![0xff00_0000, 0xff00_ff00, 0xff00_00ff, 0xffff_ffff],
        )
        .unwrap();
        for map_px in [0x0000_0000, 0x00ff_8000, 0x0000_ff00] {
            let map = Canvas::new(4, 1, map_px);
            let out = displacement_map(&canvas, &map, 10.0, 10.0).unwrap();
            assert_eq!(out.pixels, canvas.pixels, "map {map_px:08x} displaced");
        }
    }

    #[test]
    fn proof12_huge_finite_rotation_not_destructive() {
        // 2e38 degrees is finite but to_radians overflows
        // to inf, sin_cos NaN, dimensions collapsed to
        // 1x1: the selection was erased and success
        // reported. Normalise before converting.
        // Full-canvas: the 256-degree bounding box does
        // not fit, so refusal (unmutated) is correct.
        let mut canvas = Canvas::new(4, 4, 0xffff_0000);
        let result = canvas.transform_region(
            Selection {
                x: 0,
                y: 0,
                width: 4,
                height: 4,
            },
            SelectionTransform::Rotate(2.0e38),
            0,
        );
        assert!(result.is_none());
        assert_eq!(canvas.pixels, vec![0xffff_0000; 16], "refusal mutated");
        // With room, the same angle rotates for real.
        let mut canvas = Canvas::new(8, 8, 0xffff_ffff);
        for y in 2..6 {
            for x in 2..6 {
                canvas.pixels[y * 8 + x] = 0xffff_0000;
            }
        }
        let result = canvas.transform_region(
            Selection {
                x: 2,
                y: 2,
                width: 4,
                height: 4,
            },
            SelectionTransform::Rotate(2.0e38),
            0xffff_ffff,
        );
        assert!(result.is_some());
        assert!(
            canvas.pixels.iter().any(|&px| px == 0xffff_0000),
            "rotation erased the selection"
        );
        let rotated = Canvas::new(4, 4, 0xffff_0000).rotated(2.0e38);
        assert!(rotated.width > 1 && rotated.height > 1, "rotated collapsed");
    }

    #[test]
    fn proof12_render_atlas_case_duplicates_and_source_cap() {
        // render_atlas duplicate checks were case-sensitive
        // while pack/parse refuse case-insensitive
        // duplicates, and the source list was uncapped
        // (quadratic duplicate scan).
        let sprite = |name: &str| (name.to_string(), Canvas::new(2, 2, 0xffff_0000));
        let placed = |name: &str, x: u32| PlacedSprite {
            name: name.to_string(),
            x,
            y: 0,
            width: 2,
            height: 2,
        };
        let plan = AtlasPlan {
            width: 4,
            height: 2,
            padding: 0,
            placements: vec![placed("Hero", 0), placed("hero", 2)],
        };
        assert!(
            render_atlas(&[sprite("Hero"), sprite("hero")], &plan, 0).is_none(),
            "case-duplicate placements rendered"
        );
        let many: Vec<(String, Canvas)> = (0..=MAX_SPRITES)
            .map(|i| (format!("s{i}"), Canvas::new(1, 1, 0xffff_0000)))
            .collect();
        let plan = AtlasPlan {
            width: 1,
            height: 1,
            padding: 0,
            placements: vec![PlacedSprite {
                name: "s0".to_string(),
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            }],
        };
        assert!(
            render_atlas(&many, &plan, 0).is_none(),
            "over-cap source list accepted"
        );
    }
}
