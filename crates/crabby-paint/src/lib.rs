//! Crabby Paint core: layered raster document (visibility,
//! opacity, blend modes, merge) with brush/spray, shapes,
//! flood fill, selection copy/cut/paste/crop and content
//! transforms (flip/rotate/scale/nudge, carrying the layer
//! mask and fully-enclosed text objects with the pixels),
//! destructive adjustments plus non-destructive adjustment
//! layers (invert/grayscale/sepia/brightness-contrast/
//! saturation/hue-shift/levels/gamma/posterize/threshold
//! over the composite beneath, gated by
//! visibility/opacity/mask), a tone histogram with
//! auto-levels, and destructive emboss/edge-detect/pixelate/
//! Gaussian-blur/median/noise/vignette neighbourhood effects,
//! per-pixel selection masks (ellipse/lasso/magic-wand,
//! combine/grow/shrink/feather, masked fill/clear/extract),
//! palette interchange/extraction/quantizing (GIMP `.gpl`,
//! hex/HSL, median-cut, Floyd-Steinberg dither), and conic/
//! diamond/repeating/reflecting/dithered gradients,
//! imaging depth (resampling kernels, extra blend modes,
//! fill metrics/wand diagnostics, image statistics,
//! Lab/ΔE2000 colour science, pressure curves and
//! jittered stamp sampling, in `imaging`),
//! studio tools (symmetry painting, arrow/Bézier shapes,
//! clone stamp, smudge, trim/border, grid/guide snap and
//! export-preset sizing, in `studio`), pro tools (perspective
//! warp/lens distortion, path simplification/smoothing/
//! text-on-path layout, ordered + extra error-diffusion
//! dithering, animation frames/onion skin, seamless tiling,
//! diffusion inpainting, measurement/rulers/guides, in
//! `pro_tools`), bounded undo history,
//! PNG/BMP export,
//! engine-decoder image import, and a semantic agent API
//! with permissions and audit.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! is a drawing window on the shared Crabby UI engine.
//!
//! Layer masks, 12 blend modes, brush dynamics (pressure/velocity/
//! taper/stabilizer) and gradient fills live in `document`/`paint_ops`;
//! the text tool (`text_tool`) commits typed text as retained,
//! re-editable text objects on the active layer (content,
//! position, family/size/bold/colour plus a glyph raster
//! rendered from that model), in the family the font picker
//! (`font_picker`) selected from the system catalog; flatten
//! composites them over their layer, merge-down bakes them
//! into pixels. The layered `.crabbypaint` project format
//! (v3; v1/v2 still readable) lives in `project` and persists
//! text objects and adjustment layers; PNG/BMP export still
//! flattens, honestly
//! labelled in the GUI.
//! IME composition (preedit underlined in the entry,
//! candidate popup where the backend supplies one, commit/
//! cancel) is live in the text tool; honest limits: bold is
//! synthetic, composition sits at the entry caret (no
//! mid-text caret) in the single chosen face (no per-glyph
//! fallback),
//! brush/eraser paint beneath text objects and destructive
//! adjustments do not affect them (adjustment layers above a
//! text layer do adjust its flattened glyphs, non-destructively),
//! seeded noise is destructive-only (every other Adjust
//! kind, neighbourhood and histogram-driven included, also
//! works as a non-destructive adjustment layer), selection
//! masks act on one canvas's pixels (not text/layer masks),
//! `.gpl` palettes are opaque RGB, and palette extraction
//! ignores under-half-alpha pixels, PNG
//! export uses the shared suite-ui encoder (filtered,
//! compressed), studio/pro tools are library/agent-API only (no
//! GUI toolbar tools yet; clone is fixed-offset per stamp and
//! smudge carries one colour), and the agent API is a library
//! facade, not a network endpoint.

//! Leap-7 depth: interchange codecs (QOI/TGA/Netpbm +
//! PNG metadata inspection, `codecs`), an SVG subset
//! import/rasterise/export (`svg`), colour-vision
//! accessibility (simulation, daltonization, contrast
//! audit, confusable pairs, gamut mapping, `access`),
//! layer effects/clipping/blend-if (`effects`), and
//! analysis/print/batch planning (perceptual hashes,
//! equalisation/CLAHE, Canny edges, print/poster/batch
//! plans, `analyze`). All library/agent-API only; GUI
//! wiring is owed integration.
//!
//! Leap-8 depth: mathematical morphology (erode/dilate/
//! open/close/gradient/top-/black-hat, skeletonisation,
//! reconstruction, `morphology`), segmentation & region
//! analysis (Otsu/triangle/adaptive thresholds, connected
//! components, boundary tracing, convex hull/solidity,
//! exact distance transform, `segment`), content-aware
//! seam-carving resize (`seam_carve`), print colour (CMYK
//! separation with GCR + ink limiting, AM/FM halftone
//! screening, channel split/merge, `cmyk`), convolution &
//! edge-preserving filters (general/separable kernels,
//! bilateral, anisotropic diffusion, Kuwahara, unsharp,
//! high-pass, `filters`), and Burt–Adelson pyramids
//! (Gaussian/Laplacian, mip chains + trilinear sampling,
//! multi-scale blending, detail boost, `pyramid`). All
//! library/agent-API only; GUI wiring is owed integration.
//!
//! Leap-9 depth: brush engine (seeded size/opacity/hue
//! jitter, scatter, procedural texture stamps, preset text
//! interchange, `brush_engine`), sprite-atlas packing +
//! manifest + responsive batch-export variants (`atlas`),
//! colour management (ICC header/tag summary, rendering
//! intents, intent soft-proof + gamut warning, JPEG segment
//! and EXIF/TIFF metadata summaries, `color_mgmt`), and an
//! editable vector path model (anchor/handle nodes, segment
//! splitting, fill/stroke, convex clip, raster booleans,
//! `vector_path`). All library/agent-API only; GUI wiring
//! is owed integration.
//!
//! Leap-10 depth: procedural generation (seeded value/
//! gradient noise, fBm/ridged/domain-warped fields, Worley
//! cells, marble/wood/checker/brick patterns, tileable
//! lattices, `procedural`), mesh/liquify warp (Catmull-Rom
//! control grid with fold detection and text interchange,
//! liquify brushes, swirl/pinch/wave/spherize/displacement
//! maps, `warp_mesh`), surface maps (height extraction,
//! tangent-space normal maps, Blinn-Phong relighting,
//! horizon ambient occlusion, curvature, `surface_maps`),
//! and frequency-domain tools (radix-2 FFT, log-magnitude
//! spectrum view, Butterworth band filters, spectral-peak
//! detection and notch filtering for periodic noise,
//! `frequency`). All library/agent-API only; GUI wiring is
//! owed integration.
//!
//! Leap-11 depth: drawing-primitive rasterisation
//! (Bresenham/supercover/Wu lines, midpoint conics, arcs,
//! thick strokes with caps, dashed polylines, scanline
//! spans under even-odd and non-zero rules, `raster`),
//! image registration (template matching SSD/SAD/NCC,
//! sub-pixel refinement, translation alignment, shift/
//! overlay, PSNR/SSIM difference metrics, Harris corners,
//! `register`), palette-extraction depth (deterministic
//! k-means++, octree and popularity quantisers, ΔE2000
//! palette quality, index maps, `quantize`), text layout
//! planning (metric-agnostic measurement, greedy and
//! optimal Knuth-Plass-style wrapping, justification,
//! tabs/truncation/hyphenation hints/hit-testing,
//! `text_layout`), and superpixels/segmentation primitives
//! (SLIC, region adjacency and similarity merging, marker
//! watershed, adaptive region growing, `superpixels`).
//! All library/agent-API only; GUI wiring is owed
//! integration.
//!
//! Leap-12 depth: 3D colour LUTs (`.cube` parse/export,
//! trilinear/tetrahedral sampling, composition, strength
//! blending, pre-flight displacement report, `lut3d`), tone
//! curves (monotone-cubic Fritsch–Carlson control points,
//! master/per-channel stacks, histogram matching, grey-
//! world/white-patch/shades-of-grey white balance, Reinhard
//! colour transfer, exposure/Reinhard/ACES tone mapping,
//! `tone_curve`), Poisson blending (seamless clone with
//! imported/mixed gradients, harmonic membrane fill,
//! trimap alpha matting with decontaminated compositing,
//! `poisson`), iso-contours and polygon offsetting
//! (marching squares with asymptotic decider, chained
//! polylines, nesting analysis, miter/bevel/round offset
//! joins, `contour`), and Delaunay/Voronoi geometry
//! (Bowyer–Watson triangulation, bisector-clipped Voronoi
//! cells, barycentric gradient-mesh rendering, IDW
//! scattered interpolation, `triangulate`). All
//! library/agent-API only; GUI wiring is owed integration.
//!
//! Leap-13 depth: dense optical flow (Lucas–Kanade,
//! Horn–Schunck, block matching, flow warping/frame
//! interpolation, forward–backward occlusion, divergence/
//! curl, `optical_flow`), restoration (PSF models,
//! Richardson–Lucy and Wiener deconvolution, non-local
//! means, TV denoise, adaptive median, Immerkäer noise
//! estimation, `restore`), multi-frame fusion (Mertens
//! exposure fusion, focus stacking with depth map, Debevec
//! HDR merge/render, median/sigma-clipped stacking,
//! `fusion`), Hough geometry (line/circle detection,
//! segment extraction, vanishing point + RANSAC, mirror
//! symmetry axis, dominant orientations, `hough`), and
//! patch-based tools (PatchMatch nearest-neighbour fields,
//! vote reconstruction, texture synthesis, Criminisi
//! exemplar inpainting, `patchmatch`). All library/agent-
//! API only; GUI wiring is owed integration.
//!
//! Leap-14 depth: wavelets (Haar/Daubechies-4 DWT,
//! VisuShrink denoising, compression planning) and block-DCT
//! codec planning (JPEG quantisation tables, zig-zag scan,
//! entropy rate estimate), GrabCut segmentation (GMM colour
//! models + exact graph cut), Telea fast-marching and
//! Navier-Stokes-style PDE inpainting, panorama geometry
//! (normalised-DLT/RANSAC homographies, cylindrical/spherical
//! projection, feather stitching), Efros-Leung texture
//! quilting with minimum-error boundary cuts, and depth
//! from defocus, all in `leap14`. All library/agent-API
//! only; GUI wiring is owed integration.
//!
//! Leap-15 depth: guided/joint edge-preserving filtering,
//! Poisson-disk sampling and weighted stippling, Retinex
//! illumination/reflectance separation, Gabor texture
//! analysis, Bayer demosaicing and sensor correction
//! (hot/dead pixels, flat-field, vignette, chromatic
//! aberration), and phase-correlation registration with
//! LSB steganography embed/extract/audit, all in `leap15`.
//! All library/agent-API only; GUI wiring is owed
//! integration.
//!
//! Leap-16 depth: Canny edge detection and structure tensors,
//! exact Euclidean distance transforms (signed fields,
//! chamfer, jump-flood nearest-seed labels, medial axis),
//! mean-shift segmentation, GLCM/Haralick and LBP texture
//! descriptors, active contours (Kass snake, Chan-Vese level
//! set), and curve fitting/simplification (Ramer-Douglas-
//! Peucker, Visvalingam-Whyatt, TLS line, Kasa/Taubin circle,
//! Schneider cubic Bezier), all in `leap16`. All
//! library/agent-API only; GUI wiring is owed integration.

//! Leap-18 depth: OKLab/OKLCh perceptual colour with Bradford
//! adaptation and CCT, image-forensics audit (noise, JPEG
//! blockiness, error-level, copy-move, double quantisation),
//! keyframe timelines with easing/motion paths, a software
//! 3-D mesh renderer, and polygon booleans/ear clipping, all
//! in `leap18`. All library/agent-API only; GUI wiring is
//! owed integration.
//!
//! Leap-19 depth: windowed SSIM/MS-SSIM/GMSD quality
//! metrics, void-and-cluster blue-noise masks with direct
//! binary search halftoning, live-wire intelligent scissors,
//! EAN/UPC/ITF barcode encode/decode, and WLS/domain-
//! transform edge-preserving smoothing, all in `leap19`.
//! All library/agent-API only; GUI wiring is owed
//! integration.
//!
//! Leap-20 depth: census/SGM stereo disparity, Gray-Scott
//! and cellular automata, marching-tetrahedra isosurfaces,
//! Radon/FBP tomography, k-d tree/DBSCAN/agglomerative
//! clustering, and Jacobi/PCA/SVD/NMF factorisation, all in
//! `leap20`. Library/agent-API only; GUI wiring is owed.
//!
//! Leap-21 depth: recursive ray tracing with a BVH and
//! Halton supersampling, wave-function-collapse tile
//! synthesis, terrain pit-filling/D8 drainage/thermal and
//! hydraulic erosion, Verlet cloth and ballistic particles,
//! PageRank/Louvain/spectral graph segmentation, and
//! Gaussian-process (kriging) interpolation, all in
//! `leap21`. Library/agent-API only; GUI wiring is owed.
//!
//!
//! Leap-22 depth: QR-code encoding (byte mode, versions
//! 1-4, Reed-Solomon, mask penalty scoring), dark-channel
//! dehazing with colour-constancy illuminant estimation,
//! and Kubelka-Munk pigment mixing with a mixture solver,
//! all in `leap22`; thin-plate-spline and moving-least-
//! squares scattered-data warps, alpha shapes, rotating
//! calipers, minimum enclosing circle, and volumetric ray
//! casting (compositing/MIP/isosurface, slices), all in
//! `leap22_geo`. Library/agent-API only; GUI wiring is owed.
//!
//! Leap-23 depth: CAM16 colour appearance (forward/inverse,
//! viewing conditions, hue quadrature, CAM16-UCS, corresponding
//! colours) and Yule-Nielsen Neugebauer halftone print
//! prediction (Demichel areas, dot gain, n-factor calibration,
//! CMY inversion), all in `leap23`; L-systems with bracketed
//! turtle graphics, iterated function systems (chaos game),
//! escape-time fractals (Mandelbrot/Julia/Burning Ship/Newton)
//! and box-counting dimension, all in `leap23_gen`; Reynolds
//! boids, Physarum slime-mould and diffusion-limited
//! aggregation agent systems, all in `leap23_agents`.
//! Library/agent-API only; GUI wiring is owed.
//!
//! Leap-17 depth: scale-space keypoints with SIFT-like
//! descriptors, mutual matching and affine RANSAC
//! verification, HOG descriptors, integral images with
//! Haar-like features and local statistics, image moments
//! (Hu invariants, shape statistics, Zernike moments), and
//! visual saliency (spectral residual, centre-surround,
//! fixation peaks, saliency crop), all in `leap17`. All
//! library/agent-API only; GUI wiring is owed integration.

pub mod access;
pub mod agent;
pub mod analyze;
pub mod atlas;
pub mod brush_engine;
pub mod canonical;
pub mod canvas;
pub mod cmyk;
pub mod codecs;
pub mod color_mgmt;
pub mod contour;
pub mod document;
pub mod effects;
pub mod filters;
pub mod font_picker;
pub mod frequency;
pub mod fusion;
pub mod hough;
pub mod imaging;
pub mod leap14;
pub mod leap15;
pub mod leap16;
pub mod leap17;
pub mod leap18;
pub mod leap19;
pub mod leap20;
pub mod leap21;
pub mod leap22;
pub mod leap22_geo;
pub mod leap23;
pub mod leap23_agents;
pub mod leap23_gen;
pub mod lut3d;
pub mod morphology;
pub mod optical_flow;
pub mod paint_ops;
pub mod palette;
pub mod patchmatch;
pub mod poisson;
pub mod pro_tools;
pub mod procedural;
pub mod project;
pub mod proof10;
pub mod proof11;
pub mod proof12;
pub mod proof13;
pub mod proof14;
pub mod proof15;
pub mod proof16;
pub mod proof17;
pub mod proof18;
pub mod proof19;
pub mod proof2;
pub mod proof20;
pub mod proof21;
pub mod proof22;
pub mod proof23;
pub mod proof24;
pub mod proof25;
pub mod proof3;
pub mod proof4;
pub mod proof5;
pub mod proof6;
pub mod proof7;
pub mod proof8;
pub mod proof9;
pub mod pyramid;
pub mod quantize;
pub mod raster;
pub mod register;
pub mod restore;
pub mod seam_carve;
pub mod segment;
pub mod selection_mask;
pub mod strings;
pub mod studio;
pub mod superpixels;
pub mod surface_maps;
pub mod svg;
pub mod text_layout;
pub mod text_tool;
pub mod tone_curve;
pub mod triangulate;
pub mod vector_path;
pub mod warp_mesh;
pub use crabby_suite_ui::png;

pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry, CanvasHealth, CanvasInfo};
pub use canvas::{
    blend_over, decode_to_canvas, demo_artwork, encode_bmp, harmonies, hsv_to_argb, lerp_color,
    rgb_to_hsv, Canvas, Histogram, History, SelectionTransform, MAX_CANVAS_DIM,
};
pub use document::{
    blend_layer_pixel, Adjustment, BlendMode, DocHistory, Document, Layer, Selection,
    SelectionHandle, TextObject,
};
pub use font_picker::{FontCatalog, FontFamily, FontPicker, ResolvedFont};
pub use imaging::{
    analyze_palette, argb_to_lab, blend_extra_pixel, color_matches, contrast_ratio, delta_e_2000,
    delta_e_76, draw_jittered_stroke, extra_blend_rgb, flood_fill_with, histogram_percentile,
    image_stats, is_consistent_canvas, nearest_palette_color, relative_luminance, sample_stroke,
    scaled_with, wand_report, DominantColor, ExtraBlendMode, FillMetric, ImageStats, Lab,
    PaletteReport, PressureCurve, ResampleKernel, StampSample, WandReport, MAX_DOMINANT_COLORS,
    MAX_PALETTE_ANALYSIS, MAX_RESAMPLE_PIXELS, MAX_STAMP_SAMPLES, MAX_STROKE_INPUT_POINTS,
    MAX_TRACKED_COLORS,
};
pub use paint_ops::{
    gradient_color, gradient_fill, gradient_fill_ex, stroke_dynamic, BrushDynamics, GradientKind,
    GradientRepeat, Stabilizer, StrokePoint, MAX_STROKE_STAMPS, MAX_STROKE_WORK,
};
pub use palette::{
    color_distance, extract_palette, format_hex_color, format_hex_color_argb, hsl_to_argb,
    parse_hex_color, rgb_to_hsl, sanitize_palette_name, Palette, MAX_GPL_BYTES, MAX_PALETTE_COLORS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use pro_tools::{
    catmull_rom_points, convert_length, dither_grayscale, dither_preview, frame_diff, inpaint,
    inpaint_color, inpaint_transparent, is_seamless, layout_text_on_path, lens_distort,
    make_seamless, measure_points, offset_wrap, path_length, path_stats, perspective_rectify,
    perspective_warp_to_quad, point_at_distance, point_in_polygon, polygon_centroid,
    polygon_perimeter, polygon_signed_area, quantize_dithered, resample_path, ruler_ticks,
    sanitize_dpi, seam_score, simplify_path, smooth_path, tile_preview, AnimFrame, Animation,
    DitherMethod, DitherPreview, FrameDiff, GlyphPlacement, GuideSet, Homography, LoopMode,
    MeasureUnit, Measurement, PathStats, RulerTick, SeamScore, MAX_ANIM_FRAMES, MAX_FRAME_MS,
    MAX_GUIDE_SET, MAX_INPAINT_WORK, MAX_PATH_GLYPHS, MAX_PATH_OUTPUT, MAX_PATH_POINTS,
    MAX_PRO_PIXELS, MAX_RULER_TICKS, MIN_FRAME_MS,
};
pub use project::{
    decode_project, encode_project, is_project, save_project_file, try_encode_project,
    PROJECT_EXTENSION,
};
pub use selection_mask::{
    CombineOp, SelectionMask, MAX_MASK_RADIUS, MAX_POLYGON_POINTS, MAX_SAMPLE_RADIUS,
};
pub use studio::{
    add_border, arrow_head_points, arrow_shape, clone_stamp, content_bounds, cubic_bezier_points,
    draw_cubic_bezier, draw_quadratic_bezier, export_scaled, export_size, quadratic_bezier_points,
    smudge_stroke, snap_point, stamp_symmetric, stroke_symmetric, symmetry_points, trim,
    ArrowHeads, ExportPreset, SnapResult, SymmetryMode, TrimMode, MAX_BEZIER_SEGMENTS, MAX_GUIDES,
    MAX_RADIAL_SECTORS, MAX_STUDIO_POINTS, MAX_STUDIO_RADIUS, MAX_TRIM_PADDING, MIN_RADIAL_SECTORS,
};
pub use text_tool::{
    clamp_text_size, commit_entry, commit_entry_with_font, entry_from_object, make_text_object,
    make_text_object_ui_font, measure_entry, rasterize_entry, CandidateList, CompositionState,
    TextEntry, CANDIDATE_MAX_CHARS, CANDIDATE_MAX_ITEMS, TEXT_MAX_CHARS, TEXT_SIZE_MAX,
    TEXT_SIZE_MIN,
};

/// Wall-clock Unix seconds for audit entries.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub use access::{
    audit_palette_contrast, best_text_on, chromaticity, confusable_pairs, daltonize_canvas,
    daltonize_color, gamut_map_lab, in_gamut, simulate_canvas, simulate_color, ColorGamut,
    ConfusablePair, ContrastAudit, ContrastPair, VisionDeficiency, MAX_AUDIT_COLORS,
    MAX_REPORT_PAIRS,
};
pub use analyze::{
    average_hash, canny_edges, clahe, difference_hash, equalize_histogram, hamming_distance,
    hash_similarity, laplacian_edges, perceptual_hash, plan_batch, plan_poster, plan_print,
    BatchInput, BatchItemPlan, BatchOp, BatchPlan, EdgeMap, PaperSize, PosterPlan, PrintFit,
    PrintPlan, Similarity, MAX_ANALYZE_PIXELS, MAX_BATCH_ITEMS, MAX_BATCH_OPS, MAX_TEMPLATE_CHARS,
};
pub use cmyk::{
    cmyk_to_argb, halftone_plate, halftone_preview, limit_total_ink, merge_channels,
    registration_black, rgb_to_cmyk, rich_black, separate, split_channels, Channel, Cmyk,
    HalftoneMethod, InkCoverage, Separations, MAX_CMYK_PIXELS, MAX_HALFTONE_CELL, SCREEN_ANGLES,
};
pub use codecs::{
    decode_interchange, decode_netpbm, decode_qoi, decode_tga, encode_pgm, encode_ppm, encode_qoi,
    encode_tga, parse_png_metadata, sniff_format, ImageFormat, PngMetadata, PngTextEntry,
    MAX_CODEC_BYTES, MAX_CODEC_PIXELS, MAX_PNG_CHUNKS, MAX_PNG_TEXT_CHARS, MAX_PNG_TEXT_ENTRIES,
};
pub use effects::{
    apply_blend_if, apply_clipping_mask, apply_effects, drop_shadow, inner_shadow, outer_glow,
    stroke_outline, BlendIf, LayerEffect, StrokePosition, MAX_EFFECT_OFFSET, MAX_EFFECT_PIXELS,
    MAX_EFFECT_RADIUS, MAX_EFFECT_STACK,
};
pub use filters::{
    anisotropic_diffusion, bilateral, box_kernel, convolve, convolve_separable, gaussian_kernel_1d,
    high_pass, kuwahara, laplacian_kernel, motion_blur_kernel, sobel_kernel, unsharp_mask,
    EdgeMode, MAX_DIFFUSION_ITERATIONS, MAX_FILTER_PIXELS, MAX_FILTER_RADIUS, MAX_FILTER_WORK,
    MAX_KERNEL_SIDE,
};
pub use morphology::{
    binarize, binary_morphology, dilate, erode, morphology, reconstruct_by_dilation, skeletonize,
    MorphOp, StructuringElement, MAX_MORPH_ITERATIONS, MAX_MORPH_PIXELS, MAX_MORPH_RADIUS,
    MAX_MORPH_WORK, MAX_SKELETON_PASSES,
};
pub use pyramid::{
    detail_boost, gaussian_pyramid, laplacian_pyramid, max_levels, mip_chain, pyramid_blend,
    reconstruct_laplacian, sample_mip, LapLevel, MAX_PYRAMID_LEVELS, MAX_PYRAMID_PIXELS,
};
pub use seam_carve::{
    carve_resize, energy_map, find_horizontal_seam, find_vertical_seam, insert_vertical_seam,
    remove_vertical_seam, CarveReport, EnergyMode, Seam, MAX_CARVE_DELTA, MAX_CARVE_PIXELS,
    MAX_CARVE_WORK, PROTECT_ENERGY,
};
pub use segment::{
    adaptive_threshold, colorize_labels, connected_components, convex_hull, distance_canvas,
    distance_transform, foreground_solidity, otsu_threshold, polygon_area, trace_boundary,
    triangle_threshold, AdaptiveMethod, ComponentMap, ComponentStats, Connectivity,
    MAX_ADAPTIVE_RADIUS, MAX_BOUNDARY_POINTS, MAX_REPORTED_COMPONENTS, MAX_SEGMENT_PIXELS,
};
pub use svg::{
    canvas_to_svg, export_svg, parse_svg, rasterize_svg, SvgDocument, SvgShape, MAX_SVG_BYTES,
    MAX_SVG_COORD, MAX_SVG_EXPORT_PIXELS, MAX_SVG_POINTS, MAX_SVG_SHAPES, MAX_SVG_TOTAL_POINTS,
};

pub use atlas::{
    manifest_text, next_power_of_two, pack_sprites, parse_manifest, plan_batch_exports,
    render_atlas, sanitize_sprite_name, standard_batch_variants, AtlasPlan, BatchExportItem,
    PlacedSprite, SpriteSpec, MAX_ATLAS_DIM, MAX_ATLAS_PIXELS, MAX_BATCH_VARIANTS,
    MAX_MANIFEST_BYTES, MAX_SPRITES, MAX_SPRITE_NAME_CHARS,
};
pub use brush_engine::{
    apply_stamps, paint_textured_stroke, plan_stroke, sanitize_preset_name, BrushPreset, Stamp,
    TextureKind, MAX_BRUSH_RADIUS, MAX_PATH_POINTS as MAX_BRUSH_PATH_POINTS, MAX_PLANNED_STAMPS,
    MAX_PRESET_BYTES, MAX_PRESET_NAME_CHARS,
};
pub use color_mgmt::{
    apply_soft_proof, gamut_report, gamut_warning_mask, gamut_warning_overlay, list_jpeg_segments,
    naive_total_ink, parse_exif_tiff, parse_icc, soft_proof_pixel, ExifSummary, GamutReport,
    IccSummary, IccTag, JpegSegment, RenderingIntent, MAX_EXIF_ENTRIES, MAX_ICC_BYTES,
    MAX_ICC_TAGS, MAX_METADATA_BYTES, MAX_METADATA_ITEMS, MAX_METADATA_STRING_CHARS,
};
pub use vector_path::{
    boolean_mask, fill_path, stroke_path, BoolOp, FillRule, NodeKind, PathNode, VectorPath,
    MAX_BOOLEAN_PIXELS, MAX_FLATTENED_POINTS, MAX_PATH_COORD, MAX_PATH_NODES,
};

pub use frequency::{
    detect_spectral_peaks, fft_1d, frequency_filter, next_pow2, notch_filter, spectrum_canvas,
    spectrum_of_canvas, spectrum_of_field, spectrum_report, BandKind, BandSpec, SpectralPeak,
    Spectrum, SpectrumReport, MAX_FFT_PIXELS, MAX_FFT_SIDE, MAX_SPECTRAL_PEAKS,
};
pub use procedural::{
    domain_warped_fbm, fbm, field_stats, gradient_noise, normalize_field, pattern_field,
    pattern_value, render_pattern, ridged_fbm, threshold_field, value_noise, worley, FbmSpec,
    FieldStats, NoiseKind, PatternKind, PatternSpec, WorleySample, MAX_OCTAVES, MAX_PROCEDURAL_DIM,
    MAX_PROCEDURAL_PIXELS, MAX_TILE_PERIOD,
};
pub use surface_maps::{
    ambient_occlusion, canvas_normal_map, curvature_field, curvature_map, decode_normal,
    encode_normal, height_field, height_to_canvas, normal_at, normal_field, normal_map, relight,
    surface_report, HeightSource, LightSpec, SurfaceReport, MAX_AO_RADIUS, MAX_SURFACE_PIXELS,
};
pub use warp_mesh::{
    displacement_map, liquify, pinch_bulge, spherize, swirl, wave, LiquifyBrush, MeshWarp,
    MAX_DISPLACEMENT, MAX_MESH_POINTS, MAX_MESH_TEXT_BYTES, MAX_WARP_PIXELS,
};

pub use quantize::{
    compare_quantizers, index_map, kmeans_palette, merge_close_colors, octree_palette,
    palette_quality, popularity_palette, sort_palette, KMeansResult, PaletteQuality, PaletteSort,
    QuantizerComparison, MAX_KMEANS_ITERATIONS, MAX_QUANT_COLORS, MAX_QUANT_PIXELS,
    MAX_QUANT_SAMPLES,
};
pub use raster::{
    arc_points, bresenham_line, dashed_polyline, draw_circle, draw_coverage, draw_ellipse,
    draw_line_aa, fill_polygon, fill_spans, midpoint_circle, midpoint_ellipse, polygon_spans,
    rounded_rect_spans, spans_area, supercover_line, thick_line, wu_line, CoveragePoint, LineCap,
    RasterFillRule, Span, MAX_RASTER_COORD, MAX_RASTER_POINTS, MAX_RASTER_RADIUS,
    MAX_RASTER_VERTICES,
};
pub use register::{
    align_translation, difference_canvas, difference_stats, harris_corners, match_score_map,
    overlay_shifted, shift_canvas, subpixel_offset, template_match, Alignment, Corner, DiffStats,
    MatchMetric, ShiftFill, TemplateMatch, MAX_CORNERS, MAX_REGISTER_PIXELS, MAX_REGISTER_WORK,
    MAX_SHIFT,
};
pub use superpixels::{
    merge_similar, region_adjacency, region_grow, slic, superpixel_boundaries,
    superpixel_mean_canvas, watershed, Adjacency, GrownRegion, SuperpixelCenter, SuperpixelMap,
    MAX_SLIC_ITERATIONS, MAX_SUPERPIXELS, MAX_SUPERPIXEL_PIXELS, MAX_WATERSHED_SEEDS,
};
pub use text_layout::{
    expand_tabs, hit_test, hyphenation_points, justify_line, layout_block, measure_text,
    measure_word, monospace_advance, raggedness, truncate_to_width, wrap_greedy, wrap_optimal,
    BlockLayout, BlockSpec, LineBox, PlacedLine, TextAlign, WrapOptions, MAX_LAYOUT_CHARS,
    MAX_LAYOUT_LINES, MAX_LAYOUT_SIZE, MAX_LAYOUT_WORDS,
};

pub use contour::{
    canvas_contours, contour_report, luma_field, marching_squares, marching_squares_segments,
    polygon_offset, polygon_signed_area as contour_signed_area, Contour, ContourReport, JoinStyle,
    MAX_CONTOUR_SAMPLES, MAX_CONTOUR_SEGMENTS, MAX_OFFSET_DISTANCE, MAX_OFFSET_POINTS,
};
pub use lut3d::{
    parse_cube, Lut3d, LutMethod, LutReport, MAX_CUBE_BYTES, MAX_LUT_PIXELS, MAX_LUT_SIZE,
    MAX_LUT_TITLE_CHARS,
};
pub use poisson::{
    alpha_matte, composite_matte, membrane_fill, seamless_clone, PoissonMode, PoissonReport,
    Trimap, MAX_POISSON_ITERATIONS, MAX_POISSON_PIXELS, MAX_POISSON_WORK,
};
pub use proof2::{audit_alpha, canonical_argb, canonicalize_canvas, is_canonical_argb, AlphaAudit};
pub use tone_curve::{
    apply_channel_luts, apply_gains, estimate_white_balance, histogram_match_luts, match_histogram,
    tone_map_canvas, tone_map_rgb, transfer_color, ChannelCurves, ToneCurve, ToneMapOperator,
    WhiteBalanceMethod, MAX_CURVE_POINTS, MAX_TONE_PIXELS, MAX_WB_GAIN,
};
pub use triangulate::{
    barycentric, delaunay, nearest_point, render_gradient_mesh, sample_barycentric, sample_idw,
    voronoi_cells, Triangle, Triangulation, VoronoiCell, MAX_MESH_PIXELS, MAX_POINT_COORD,
    MAX_TRIANGULATION_POINTS,
};

pub use fusion::{
    exposure_weight_map, focus_measure, focus_stack, fuse_exposures, mean_stack, median_stack,
    merge_hdr, render_hdr, sigma_clipped_stack, stack_report, FocusMeasure, FusionWeights,
    HdrImage, StackReport, MAX_FUSION_FRAMES, MAX_FUSION_FRAME_PIXELS, MAX_FUSION_LEVELS,
    MAX_FUSION_PIXELS,
};
pub use hough::{
    dominant_orientations, edge_points, hough_circles, hough_lines, hough_lines_from_edges,
    line_report, line_segments, symmetry_axis, vanishing_point, vanishing_point_ransac, EdgePoint,
    HoughCircle, HoughLine, LineReport, LineSegment, SymmetryReport, MAX_CIRCLE_RADIUS,
    MAX_DETECTIONS, MAX_HOUGH_PIXELS, MAX_HOUGH_VOTES, MAX_RADIUS_STEPS, MAX_SYMMETRY_WORK,
    MAX_THETA_STEPS,
};
pub use optical_flow::{
    block_matching, curl, divergence, flow_to_canvas, forward_backward_error, horn_schunck,
    interpolate_frames, lucas_kanade, occlusion_mask, smooth_flow, warp_by_flow, FlowField,
    FlowStats, MotionVector, MAX_BLOCK_SIDE, MAX_FLOW_ITERATIONS, MAX_FLOW_MAGNITUDE,
    MAX_FLOW_PIXELS, MAX_FLOW_WINDOW, MAX_SEARCH_RADIUS,
};
pub use patchmatch::{
    exemplar_inpaint, nearest_patch, patch_distance, patchmatch, reconstruct, synthesize_texture,
    Nnf, MAX_PATCH_ITERATIONS, MAX_PATCH_PIXELS, MAX_PATCH_RADIUS,
};
pub use restore::{
    adaptive_median, convolve_psf, estimate_noise_sigma, mean_squared_error, non_local_means,
    richardson_lucy, sharpness, tv_denoise, wiener_deconvolve, Psf, MAX_NLM_PATCH, MAX_NLM_SEARCH,
    MAX_PSF_SIDE, MAX_RESTORE_PIXELS, MAX_RL_ITERATIONS, MAX_TV_ITERATIONS,
};

pub use leap14::{
    dct_1d_8, dct_2d_8x8, dct_report, dct_round_trip, defocus_sigma, depth_from_defocus,
    dequantize_block, dwt_1d, dwt_2d, entropy_estimate_bits, estimate_homography,
    fast_marching_times, fit_gmm, grabcut, grabcut_rect, hole_from_rect, idct_1d_8, idct_2d_8x8,
    idwt_1d, idwt_2d, last_nonzero_scan, max_wavelet_levels, median, min_error_cut_horizontal,
    min_error_cut_vertical, navier_stokes_inpaint, project_point, quantize_block, quilt_texture,
    ransac_homography, reprojection_error, scaled_quant_table, shrink, stitch_pair, telea_inpaint,
    trimap_from_rect, universal_threshold, warp_bounds, warp_homography, warp_projection,
    wavelet_compress_plan, wavelet_denoise, wavelet_noise_sigma, wavelet_report, zigzag_scan,
    DctReport, DefocusDepth, DefocusModel, GaussianComponent, GaussianMixture, GrabCutResult,
    HomographyMatrix, Projection, QuiltReport, QuiltSpec, RansacHomography, Shrinkage, TrimapLabel,
    WarpBounds, WaveletCompressPlan, WaveletDecomposition, WaveletKind, WaveletReport,
    JPEG_CHROMA_QUANT, JPEG_LUMA_QUANT, MAX_CORRESPONDENCES, MAX_GMM_COMPONENTS,
    MAX_GRABCUT_ITERATIONS, MAX_GRABCUT_PIXELS, MAX_LEAP14_PIXELS, MAX_NS_ITERATIONS,
    MAX_PANORAMA_DIM, MAX_PANORAMA_PIXELS, MAX_QUILT_BLOCK, MAX_QUILT_PIXELS, MAX_QUILT_WORK,
    MAX_RANSAC_ITERATIONS, MAX_RANSAC_WORK, MAX_TELEA_RADIUS, MAX_WAVELET_LEVELS, ZIGZAG,
};

pub use leap15::{
    apply_gain_field, bayer_mosaic, bit_plane, correct_chromatic_aberration,
    correct_sensor_defects, crc32, demosaic, demosaic_report, detect_sensor_defects,
    flat_field_correct, flat_field_correct_dark, flatten_illumination, gabor_bank_report,
    gabor_features, gabor_kernel, gabor_orientation_field, gabor_response, guided_detail_enhance,
    guided_feather, guided_filter_canvas, guided_filter_field, guided_report, guided_smooth,
    guided_upsample, illumination_field, joint_bilateral, phase_align, phase_correlation,
    poisson_disk, poisson_disk_canvas, poisson_disk_variable, render_stipple, retinex_msr,
    retinex_report, retinex_ssr, sample_report, sensor_report, stego_audit, stego_capacity,
    stego_embed, stego_extract, stipple_density, stipple_points, texture_distance,
    translate_canvas, vignette_gain_field, BayerPattern, DemosaicMethod, DemosaicReport,
    GaborEnergy, GaborKernel, GaborReport, GuidedReport, PhaseShift, RetinexReport, SamplePoint,
    SampleReport, SensorDefect, SensorReport, StegoAudit, MAX_GABOR_KERNEL, MAX_GABOR_ORIENTATIONS,
    MAX_GABOR_SCALES, MAX_GUIDED_RADIUS, MAX_LEAP15_PIXELS, MAX_LLOYD_ITERATIONS, MAX_PHASE_PIXELS,
    MAX_RETINEX_SCALES, MAX_SAMPLE_POINTS, MAX_SENSOR_DEFECTS, MAX_STEGO_BYTES, STEGO_OVERHEAD,
};

pub use leap16::{
    canny_detect, canny_report, chamfer_distance, chan_vese_segment, distance_outline,
    distance_report, exact_distance_transform, fit_bezier_cubic, fit_circle_kasa,
    fit_circle_taubin, fit_line_tls, glcm, glcm_feature_distance, glcm_report, gradient_field,
    hysteresis, jitter_points, label_areas, lbp_canvas, lbp_code, lbp_descriptor, lbp_distance,
    lbp_transitions, lbp_uniform_bin, mean_shift_report, mean_shift_segment, medial_axis,
    nearest_seed_labels, non_max_suppress, polyline_curvature, polyline_length, rdp_simplify,
    rdp_simplify_closed, signed_distance, signed_polygon_area, snake_circle, snake_fit,
    structure_tensor, tensor_report, threshold_mask, visvalingam_simplify, BezierFit, CannyReport,
    CannyResult, ChanVeseResult, ChanVeseSpec, CircleFit, DistanceField, DistanceReport,
    DistanceSide, Glcm, GlcmFeatures, GlcmReport, GradientField, LbpDescriptor, LineFit,
    MeanShiftKernel, MeanShiftRegion, MeanShiftReport, MeanShiftResult, MeanShiftSpec, SnakeResult,
    SnakeSpec, StructureTensor, TensorReport, MAX_CANNY_SIGMA, MAX_CONTOUR_ITERATIONS,
    MAX_CURVE_COORD, MAX_GLCM_DISTANCE, MAX_GLCM_LEVELS, MAX_LEAP16_PIXELS,
    MAX_MEAN_SHIFT_ITERATIONS, MAX_MEAN_SHIFT_SPATIAL, MAX_POLYLINE_POINTS, MAX_SEEDS,
    MAX_SNAKE_POINTS,
};

pub use leap17::{
    apply_affine, box_blur_integral, canvas_moments, center_surround_saliency, combine_saliency,
    describe_keypoints, descriptor_distance, detect_keypoints, estimate_affine, field_moments,
    haar_feature_bank, haar_feature_value, haar_report, hog_cell_histograms, hog_descriptor,
    hog_distance, hog_report, hu_distance, integral_from_field, integral_image, keypoint_report,
    local_contrast_normalize, local_stats, local_std_canvas, luma_moments, mask_moments,
    match_descriptors, moments_report, ransac_affine, rect_mean, rect_std, rect_sum, rect_variance,
    render_hog, saliency_best_window, saliency_canvas, saliency_crop, saliency_peaks,
    saliency_report, shape_stats, spectral_residual_saliency, zernike_distance, zernike_moments,
    AffineModel, AffineRansac, DescriptorMatch, HaarFeature, HaarKind, HaarReport, HogDescriptor,
    HogReport, HogSpec, IntegralImage, Keypoint, KeypointDescriptor, KeypointReport, KeypointSpec,
    LocalStats, Moments, MomentsReport, SaliencyPeak, SaliencyReport, ShapeStats, ZernikeMoment,
    DESCRIPTOR_DIM, MAX_AFFINE_POINTS, MAX_HAAR_FEATURES, MAX_HOG_CELL, MAX_HOG_DIM, MAX_KEYPOINTS,
    MAX_KEYPOINT_OCTAVES, MAX_LEAP17_PIXELS, MAX_LEAP17_WORK, MAX_LOCAL_RADIUS, MAX_MATCH_PAIRS,
    MAX_POINT_COORD_17, MAX_RANSAC_ITERATIONS_17, MAX_SALIENCY_PEAKS, MAX_SCALES_PER_OCTAVE,
    MAX_ZERNIKE_ORDER,
};

pub use leap18::{
    argb_to_cct, argb_to_oklab, argb_to_oklch, argb_to_xyz, blockiness_report, bradford_adapt,
    cct_to_argb, copy_move_detect, delta_e_94, delta_e_cmc, delta_e_ok, dirty_rect, dirty_tiles,
    double_quantization_score, ear_clip_triangulate, error_level_canvas, forensic_report,
    forensic_suspicion, frame_schedule, gamut_map_oklch, interpolate_oklch, lab_to_xyz,
    linear_to_srgb, mesh_report, noise_heat_canvas, noise_report, noise_residual, oklab_to_argb,
    oklab_to_oklch, oklch_in_gamut, oklch_to_argb, oklch_to_oklab, perceptual_gradient,
    perceptual_report, polygon_boolean, polygon_centroid18, polygon_contains_point,
    polygon_is_convex, polygon_is_simple, polygons_intersect, region_area, render_mesh,
    retime_frames, srgb_to_linear, white_balance, xyz_to_argb, xyz_to_lab, BlockinessReport,
    BooleanOp, Camera, ColourKey, ColourTrack, CopyMovePair, DirtyRect, Easing, ForensicReport,
    Mesh, MeshReport, MotionPath, NoiseReport, Oklab, Oklch, PerceptualReport, Polygon18,
    PolygonRegion, RenderOptions, ScalarKey, ScalarTrack, Shading, TrackLoopMode, Vec3, WhitePoint,
    Xyz, MAX_BOOLEAN_POINTS, MAX_COORD_18, MAX_COPY_MOVE_PAIRS, MAX_COPY_MOVE_WINDOWS,
    MAX_FORENSIC_BLOCK, MAX_GRADIENT_STEPS, MAX_KEYFRAMES, MAX_LEAP18_PIXELS, MAX_LEAP18_WORK,
    MAX_MESH_FACES, MAX_MESH_VERTICES, MAX_MOTION_PATH_POINTS, MAX_RENDER_DIM,
};

pub use leap19::{
    apply_blue_noise_mask, barcode_check_digit, barcode_scanline, blue_noise_halftone,
    channel_ssim, decode_barcode_scanline, direct_binary_search, domain_transform_smooth,
    dot_gain_simulate, encode_barcode, gmsd, ink_coverage19, live_wire_field, live_wire_map,
    live_wire_path, ms_ssim, quality_report19, render_barcode, snap_to_edge, void_and_cluster_mask,
    windowed_ssim, wls_detail_enhance, wls_smooth, worst_ssim_tiles, Barcode19, BarcodeKind,
    BlueNoiseMask, DbsReport, DbsSpec, DomainTransformSpec, DotGainReport, LiveWireField,
    LiveWireMap, LiveWireWeights, QualityReport19, QualityVerdict, SsimMap, SsimTile, WlsReport,
    WlsSpec, MAX_BARCODE_DIGITS, MAX_BARCODE_MODULES, MAX_BARCODE_RENDER_DIM, MAX_BLUE_NOISE_SIZE,
    MAX_DBS_PASSES, MAX_DT_ITERATIONS, MAX_LEAP19_PIXELS, MAX_LEAP19_WORK, MAX_WLS_ITERATIONS,
    MS_SSIM_WEIGHTS,
};

pub use leap20::{
    agglomerative, anaglyph, brians_brain, canvas_color_pca, census_transform, cyclic_ca,
    davies_bouldin, dbscan, dbscan_canvas_colors, depth_from_disparity, disparity_canvas,
    fill_occlusions, filtered_back_projection, gray_scott, inverse_radon_canvas, jacobi_eigen,
    life_soup, low_rank_approx, marching_tetrahedra, nmf, nmf_canvas, patch_pca, pca_fit,
    pca_reconstruction_mse, radon_report, radon_transform, reaction_report, render_cells,
    render_iso_mesh, render_labels, render_reaction, run_life_like, sgm_disparity,
    silhouette_score, smooth_min, stereo_consistency_check, stereo_report, CaResult, DbscanResult,
    Dendrogram, DisparityMap, EigenDecomp, GrayScottSpec, IsoMesh, KdTree, LifeRule, Linkage,
    Merge, NmfResult, PatchPcaReport, PcaModel, RadonReport, RampFilter, ReactionField,
    ReactionReport, ScalarField, SdfShape, Sinogram, StereoReport, StereoSpec, MAX_CA_STEPS,
    MAX_CENSUS_RADIUS, MAX_CLUSTER_POINTS, MAX_DISPARITY, MAX_EIGEN_DIM, MAX_FACTOR_RANK,
    MAX_HIERARCHICAL_POINTS, MAX_LEAP20_PIXELS, MAX_LEAP20_WORK, MAX_MATRIX_ENTRIES,
    MAX_NMF_ITERATIONS, MAX_RADON_ANGLES, MAX_SDF_PRIMITIVES, MAX_SGM_VOLUME_ENTRIES,
    MAX_VOLUME_VOXELS,
};

pub use leap21::{
    canvas_grid_graph, demo_ray_scene, fill_pits, flow_accumulation, gp_fit, gp_grid, gp_loo_rmse,
    gp_select_length_scale, halton, hillshade, hydraulic_erosion, louvain, modularity,
    normalized_cut, pagerank, ray_cast_bruteforce, render_cloth, render_fountain, render_gp,
    render_labels21, render_raytraced, render_rivers, render_terrain, segment_canvas_louvain,
    simulate_cloth, simulate_fountain, spectral_bisection, terrain_stats, thermal_erosion,
    wfc_render, wfc_render_tiles, wfc_solve, Bvh, ClothResult, ClothSpec, FountainResult,
    FountainSpec, GpKernel, GpModel, GpSpec, HeightField, HydraulicSpec, LouvainResult, RayCamera,
    RayHit, RayLight, RayMaterial, RayPrimitive, RayReport, RayScene, SpectralCut, TerrainStats,
    WeightedGraph, WfcResult, WfcTiles, MAX_CLOTH_ITERATIONS, MAX_CLOTH_PARTICLES,
    MAX_EROSION_DROPLETS, MAX_FOUNTAIN_PARTICLES, MAX_GP_QUERIES, MAX_GP_SAMPLES, MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES, MAX_LEAP21_PIXELS, MAX_LEAP21_WORK, MAX_PHYSICS_STEPS, MAX_RAY_DEPTH,
    MAX_RAY_LIGHTS, MAX_RAY_PRIMITIVES, MAX_RAY_SAMPLES, MAX_TERRAIN_CELLS, MAX_THERMAL_PASSES,
    MAX_WFC_CELLS, MAX_WFC_NODES, MAX_WFC_TILES,
};

pub use leap22::{
    apply_haze, box_filter_field, builtin_pigments, correct_illuminant, dark_channel, dehaze,
    estimate_atmospheric_light, estimate_illuminant, glaze_reflectance, illuminant_angular_error,
    ks_ratio_from_reflectance, mix_pigments, mix_pigments_argb, mixing_chart,
    pigment_from_reflectance, pigment_ramp, qr_data_capacity, qr_encode, qr_encode_masked,
    qr_format_bits, qr_penalty, qr_render, qr_report, qr_version_for, reed_solomon_ec,
    reflectance_from_ks, solve_mixture, transmission_map, ConstancyMethod, DehazeReport,
    DehazeSpec, MixtureSolution, Pigment, QrCode, QrLevel, QrReport, MAX_DARK_RADIUS,
    MAX_LEAP22_PIXELS, MAX_LEAP22_WORK, MAX_MIX_ITERATIONS, MAX_PIGMENTS, MAX_QR_BYTES,
    MAX_QR_VERSION,
};

pub use leap22_geo::{
    alpha_shape, calipers_report, convex_hull22, gradient_magnitude_volume, min_enclosing_circle,
    mls_deform_point, phantom_volume, polygon_area22, raycast_volume, volume_slice,
    warp_canvas_mls, warp_canvas_tps, AlphaShape, CalipersReport, Circle22, MlsKind, ScalarVolume,
    SliceAxis, TpsWarp, TransferFunction, TransferStop, VolumeCamera, VolumeMode,
    MAX_CONTROL_POINTS, MAX_LEAP22_GEO_PIXELS, MAX_LEAP22_GEO_WORK, MAX_RAY_STEPS22,
    MAX_SHAPE_POINTS, MAX_TRANSFER_STOPS, MAX_VOLUME_DIM, MAX_VOLUME_VOXELS22,
};

pub use leap23::{
    adapt_canvas_appearance, adaptation_degree, appearance_adapt_argb, cam16_canvas_report,
    cam16_forward, cam16_from_argb, cam16_inverse_jch, cam16_to_argb, cam16_ucs,
    coverage_ramp_canvas, delta_e_cam16, delta_e_cam16_ucs, demichel_areas, effective_area,
    fit_yule_nielsen_n, hue_composition, hue_quadrature, invert_cmy, luminance_factor,
    murray_davies_area, nominal_area, predict_coverage_canvas, Cam16, Cam16CanvasReport, Cam16Ucs,
    Cam16Viewing, HueComposition, NeugebauerModel, Surround, MAX_ADAPTING_LUMINANCE,
    MAX_LEAP23_PIXELS, MAX_LEAP23_WORK, MAX_NEUGEBAUER_BANDS, MAX_NEUGEBAUER_INKS,
    MAX_NEUGEBAUER_SAMPLES, MAX_RAMP_STEPS, MAX_YULE_NIELSEN_N, MIN_YULE_NIELSEN_N,
};

pub use leap23_gen::{
    affine_from_trs, barnsley_fern, binary_tree, box_counting_dimension, chaos_game, dragon_curve,
    escape_field, escape_point, fractal_plant, fractal_stats, fractal_tree_ifs, hilbert_curve,
    interpret, koch_curve, koch_snowflake, levy_c_curve, lsystem_presets, newton_field,
    newton_point, render_fractal, render_newton, render_points_density, render_turtle,
    render_turtle_shaded, sierpinski_arrowhead, sierpinski_ifs, spiral_ifs, Affine2, Bounds,
    BoxCountReport, EscapeOutcome, FractalField, FractalKind, FractalSpec, FractalStats, LSystem,
    LSystemPreset, NewtonField, NewtonOutcome, StochasticLSystem, TurtleDrawing, TurtleSegment,
    TurtleSpec, FRACTAL_PALETTE_CYCLE, MAX_BOX_COUNT_WORK, MAX_BOX_RESOLUTION, MAX_BOX_SCALES,
    MAX_FRACTAL_ITER, MAX_FRACTAL_PALETTE, MAX_IFS_BURN_IN, MAX_IFS_COORD, MAX_IFS_POINTS,
    MAX_IFS_TRANSFORMS, MAX_LEAP23_GEN_PIXELS, MAX_LEAP23_GEN_WORK, MAX_LSYSTEM_AXIOM,
    MAX_LSYSTEM_ITERATIONS, MAX_LSYSTEM_LEN, MAX_LSYSTEM_RULES, MAX_LSYSTEM_RULE_LEN,
    MAX_LSYSTEM_VISITS, MAX_TURTLE_COORD, MAX_TURTLE_DEPTH, MAX_TURTLE_RENDER_WORK,
    MAX_TURTLE_SEGMENTS,
};

pub use leap23_agents::{
    dla_dimension_estimate, dla_is_connected, flock_metrics, physarum_stats, render_boids,
    render_dla, render_dla_shaded, render_physarum, simulate_boids, simulate_dla,
    simulate_physarum, step_boids, BoidFlock, BoidSpec, DlaResult, DlaSpec, FlockMetrics,
    PhysarumResult, PhysarumSpec, PhysarumStats, MAX_BOIDS, MAX_BOID_COORD, MAX_BOID_SPEED,
    MAX_BOID_STEPS, MAX_BOID_WEIGHT, MAX_DLA_PARTICLES, MAX_DLA_STEPS, MAX_LEAP23_AGENTS_DIM,
    MAX_LEAP23_AGENTS_PIXELS, MAX_LEAP23_AGENTS_WORK, MAX_PHYSARUM_AGENTS, MAX_PHYSARUM_STEPS,
    MAX_PHYSARUM_TRAIL,
};
