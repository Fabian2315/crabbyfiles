//! Paint chrome strings (i18n): toolbar, tool names, panel
//! headings and the visible panel controls (colour, layers,
//! mask, adjustments, selection, image resize, brush
//! dynamics sliders, text controls) in English, Spanish,
//! French and German. Locale precedence: `--locale`, then
//! `CRABBY_PAINT_LOCALE`, `CRABBY_LOCALE`, `CRABBY_LANG`
//! (legacy), `LC_ALL`, `LANG`, else English. An explicit
//! `--locale` is strict (unsupported/invalid exits 2 in
//! `main`); environment values are lenient — an unsupported
//! or malformed value falls through to the next source and
//! finally to English, matching POSIX locale behaviour.
//! Regional tags are accepted everywhere (`fr_FR.UTF-8`
//! resolves to French); only the primary subtag selects
//! chrome strings. Status messages, blend-mode names (from
//! the document crate), brush preset names, font-picker
//! copy and deeper hints remain English for now — labelled
//! honestly in the README/`--help`; unknown keys/locales
//! fall back to the English string, never to a key name.
//! Narrow grid cells (layer actions, selection actions)
//! use the same kind of abbreviations English already used
//! there ("Dup"/"Del"), and `small_button` shrinks long
//! labels to fit instead of truncating them.

/// Languages with a chrome catalog, as primary subtags.
pub const SUPPORTED_LANGUAGES: [&str; 4] = ["en", "es", "fr", "de"];

/// Strict parse of a locale tag for `--locale`: `Some`
/// primary subtag only for a well-formed tag whose
/// language Paint ships (`en`/`es`/`fr`/`de`). Accepts
/// BCP-47 (`fr-FR`), POSIX (`fr_FR.UTF-8`,
/// `de_DE@euro`) and bare (`fr`) forms, case-insensitively;
/// rejects empty/malformed tags and unsupported languages
/// (`ja`, `C`, `123`, `fr--FR`, `fr!`) so a typo errors
/// instead of silently falling back to English.
pub fn parse_supported_locale(tag: &str) -> Option<&'static str> {
    // Strict means strict (proof round 10): invisible
    // padding is not trim-repaired into a supported tag.
    if tag.is_empty() {
        return None;
    }
    // Strip a POSIX modifier (`@euro`) and encoding
    // (`.UTF-8`); what remains must follow BCP-47/POSIX
    // subtag shape (proof round 11): primary, optional
    // 4-alpha script, optional 2-alpha/3-digit region,
    // then variants — one separator style throughout.
    // `fr-1`, `fr-FR-FR` and `fr_FR-FR` are malformed,
    // not French with decoration.
    let core = tag.split('@').next().unwrap_or("");
    let core = core.split('.').next().unwrap_or("");
    if core.len() > 35 || (core.contains('-') && core.contains('_')) {
        return None;
    }
    let parts: Vec<&str> = core.split(['-', '_']).collect();
    let primary = parts.first().copied().unwrap_or("");
    if primary.len() != 2 || !primary.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let alpha = |s: &str| s.chars().all(|c| c.is_ascii_alphabetic());
    let digit = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    let alnum = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric());
    let mut idx = 1;
    if idx < parts.len() && parts[idx].len() == 4 && alpha(parts[idx]) {
        idx += 1; // script
    }
    if idx < parts.len()
        && ((parts[idx].len() == 2 && alpha(parts[idx]))
            || (parts[idx].len() == 3 && digit(parts[idx])))
    {
        idx += 1; // region
    }
    let mut variants: Vec<String> = Vec::new();
    for part in &parts[idx..] {
        let variant_shaped = (5..=8).contains(&part.len()) && alnum(part)
            || part.len() == 4
                && part.chars().next().is_some_and(|c| c.is_ascii_digit())
                && alnum(part);
        if !variant_shaped || variants.iter().any(|v| v.eq_ignore_ascii_case(part)) {
            return None;
        }
        variants.push(part.to_string());
    }
    // Suffixes, when present, are at most one encoding
    // (`.UTF-8`) then at most one modifier (`@euro`), each
    // starting alphanumeric: `fr@`, `fr.`, `fr@---`,
    // `fr@euro@euro` and `fr.UTF-8.UTF-8` are malformed
    // (proof round 6).
    let rest = &tag[core.len()..];
    // Encoding/modifier start with a letter (`fr.123`
    // is not an encoding) and encodings use hyphens,
    // not underscores (`fr.UTF_8` is not UTF-8).
    let well_formed = |suffix: &str| {
        !suffix.is_empty()
            && suffix.len() <= 32
            && suffix
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let mut rest = rest;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let (encoding, tail) = match after_dot.split_once('@') {
            Some((encoding, modifier)) => (encoding, Some(modifier)),
            None => (after_dot, None),
        };
        if !well_formed(encoding) {
            return None;
        }
        rest = match tail {
            Some(modifier) => {
                if !well_formed(modifier) {
                    return None;
                }
                ""
            }
            None => "",
        };
    }
    if let Some(modifier) = rest.strip_prefix('@') {
        if !well_formed(modifier) {
            return None;
        }
        rest = "";
    }
    if !rest.is_empty() {
        return None;
    }
    let primary = primary.to_ascii_lowercase();
    SUPPORTED_LANGUAGES
        .iter()
        .find(|lang| **lang == primary)
        .copied()
}

/// Environment sources for the chrome language, highest
/// precedence first (after an explicit `--locale`).
const LOCALE_ENV_VARS: [&str; 5] = [
    "CRABBY_PAINT_LOCALE",
    "CRABBY_LOCALE",
    "CRABBY_LANG",
    "LC_ALL",
    "LANG",
];

/// Resolve the chrome language (primary subtag) from an
/// explicit `--locale` value and an injected environment
/// lookup (injected so precedence is unit-testable without
/// mutating process env). `Err` only for an explicit
/// `--locale` that is unsupported/malformed; environment
/// values are lenient and fall through, ending in `en`.
pub fn resolve_language(
    cli_locale: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    if let Some(tag) = cli_locale {
        return parse_supported_locale(tag)
            .map(str::to_string)
            .ok_or_else(|| {
                format!(
                    "unsupported --locale {tag:?} (supported: en, es, fr, de; \
                 regional tags like fr_FR.UTF-8 are accepted)"
                )
            });
    }
    for var in LOCALE_ENV_VARS {
        if let Some(value) = env(var) {
            if let Some(lang) = parse_supported_locale(&value) {
                return Ok(lang.to_string());
            }
        }
    }
    Ok("en".into())
}

/// Language for this session from the environment (see
/// module docs for precedence). Kept for existing callers
/// (`App::new`); `main` layers an explicit `--locale` on
/// top via [`resolve_language`].
pub fn session_language() -> String {
    resolve_language(None, |var| std::env::var(var).ok()).unwrap_or_else(|_| "en".into())
}

/// (key, en, es, fr, de)
const STRINGS: &[(&str, &str, &str, &str, &str)] = &[
    ("new", "New", "Nuevo", "Nouveau", "Neu"),
    ("open", "Open", "Abrir", "Ouvrir", "Öffnen"),
    (
        "save_png",
        "Save PNG",
        "Guardar PNG",
        "Enregistrer PNG",
        "PNG speichern",
    ),
    (
        "save_bmp",
        "Save BMP",
        "Guardar BMP",
        "Enregistrer BMP",
        "BMP speichern",
    ),
    (
        "save_project",
        "Save Project",
        "Guardar proyecto",
        "Enregistrer le projet",
        "Projekt speichern",
    ),
    ("brush", "Brush", "Pincel", "Pinceau", "Pinsel"),
    ("image", "Image", "Imagen", "Image", "Bild"),
    ("undo", "Undo", "Deshacer", "Annuler", "Rückgängig"),
    ("redo", "Redo", "Rehacer", "Rétablir", "Wiederholen"),
    ("tools", "Tools", "Herramientas", "Outils", "Werkzeuge"),
    ("layers", "Layers", "Capas", "Calques", "Ebenen"),
    ("adjust", "Adjust", "Ajustar", "Ajuster", "Anpassen"),
    (
        "selection",
        "Selection",
        "Selección",
        "Sélection",
        "Auswahl",
    ),
    (
        "transform",
        "Transform",
        "Transformar",
        "Transformer",
        "Transformieren",
    ),
    // Short forms: the size value ("4 px") shares this row
    // in the 156px tools panel; the long forms overlapped it.
    (
        "brush_size",
        "Brush size",
        "Tamaño pincel",
        "Taille pinceau",
        "Pinselgröße",
    ),
    (
        "recent_files",
        "Recent files",
        "Archivos recientes",
        "Fichiers récents",
        "Zuletzt verwendet",
    ),
    (
        "layer_name",
        "Layer name",
        "Nombre de capa",
        "Nom du calque",
        "Ebenenname",
    ),
    (
        "brush_dynamics",
        "Brush dynamics",
        "Dinámica del pincel",
        "Dynamique du pinceau",
        "Pinseldynamik",
    ),
    ("tool_pencil", "Pencil", "Lápiz", "Crayon", "Stift"),
    ("tool_brush", "Brush", "Pincel", "Pinceau", "Pinsel"),
    (
        "tool_spray",
        "Spray",
        "Aerógrafo",
        "Aérographe",
        "Sprühdose",
    ),
    ("tool_eraser", "Eraser", "Borrador", "Gomme", "Radierer"),
    ("tool_fill", "Fill", "Relleno", "Remplissage", "Füllen"),
    (
        "tool_gradient",
        "Gradient",
        "Degradado",
        "Dégradé",
        "Verlauf",
    ),
    ("tool_line", "Line", "Línea", "Ligne", "Linie"),
    (
        "tool_rect",
        "Rectangle",
        "Rectángulo",
        "Rectangle",
        "Rechteck",
    ),
    (
        "tool_rounded",
        "Rounded",
        "Redondeado",
        "Arrondi",
        "Abgerundet",
    ),
    ("tool_ellipse", "Ellipse", "Elipse", "Ellipse", "Ellipse"),
    (
        "tool_triangle",
        "Triangle",
        "Triángulo",
        "Triangle",
        "Dreieck",
    ),
    ("tool_star", "Star", "Estrella", "Étoile", "Stern"),
    (
        "tool_select",
        "Select",
        "Seleccionar",
        "Sélectionner",
        "Auswählen",
    ),
    ("tool_picker", "Picker", "Cuentagotas", "Pipette", "Pipette"),
    ("tool_text", "Text", "Texto", "Texte", "Text"),
    // ---- tools panel toggles + selection actions
    (
        "fill_shapes",
        "Fill shapes",
        "Rellenar",
        "Remplir",
        "Füllen",
    ),
    (
        "soft_brush",
        "Soft brush",
        "Pincel suave",
        "Pinceau doux",
        "Weicher Pinsel",
    ),
    ("sel_copy", "Copy", "Copiar", "Copier", "Kopie"),
    ("sel_cut", "Cut", "Cortar", "Couper", "Schnitt"),
    ("sel_paste", "Paste", "Pegar", "Coller", "Einfügen"),
    ("sel_delete", "Delete", "Borrar", "Suppr.", "Löschen"),
    ("sel_crop", "Crop", "Recorte", "Cadrer", "Zuschn."),
    ("sel_clear", "Clear", "Limpiar", "Effacer", "Löschen"),
    // ---- colour panel
    ("colour", "Colour", "Color", "Couleur", "Farbe"),
    ("swap", "Swap", "Cambiar", "Échanger", "Tauschen"),
    (
        "primary_secondary",
        "Primary / secondary",
        "Primario / secundario",
        "Primaire / secondaire",
        "Primär / Sekundär",
    ),
    (
        "click_to_type",
        "click to type",
        "clic para escribir",
        "cliquer pour saisir",
        "klicken zum Tippen",
    ),
    (
        "harmonies",
        "Harmonies",
        "Armonías",
        "Harmonies",
        "Harmonien",
    ),
    ("recent", "Recent", "Recientes", "Récents", "Zuletzt"),
    (
        "picked_colours_hint",
        "picked colours land here",
        "colores elegidos aquí",
        "couleurs choisies ici",
        "gewählte Farben hier",
    ),
    // ---- layers panel (abbreviated like English Dup/Del:
    // six buttons share the 236px panel, ~29px each)
    ("layer_add", "Add", "Añad.", "Ajout", "Neu"),
    ("layer_dup", "Dup", "Dupl.", "Dupl.", "Dupl."),
    ("layer_del", "Del", "Borr.", "Suppr", "Lösch"),
    ("layer_up", "Up", "Subir", "Haut", "Hoch"),
    ("layer_down", "Down", "Bajar", "Bas", "Runter"),
    ("layer_merge", "Merge", "Fus.", "Fus.", "Ver."),
    ("opacity", "Opacity", "Opacidad", "Opacité", "Deckkraft"),
    (
        "mask_on",
        "Mask: on active layer",
        "Máscara: en capa activa",
        "Masque : sur le calque actif",
        "Maske: auf aktiver Ebene",
    ),
    (
        "mask_none",
        "Mask: none on active layer",
        "Máscara: ninguna en la capa",
        "Masque : aucun sur le calque",
        "Maske: keine auf aktiver Ebene",
    ),
    // Mask-paint cycle button is one third of the panel;
    // Hide/Reveal use the bare verb outside English so the
    // label fits without truncation.
    (
        "mask_paint_off",
        "Paint: off",
        "Pintar: no",
        "Peindre : non",
        "Malen: aus",
    ),
    (
        "mask_paint_hide",
        "Paint: Hide",
        "Ocultar",
        "Cacher",
        "Verstecken",
    ),
    (
        "mask_paint_reveal",
        "Paint: Reveal",
        "Mostrar",
        "Révéler",
        "Zeigen",
    ),
    ("invert", "Invert", "Invertir", "Inverser", "Umkehren"),
    ("apply", "Apply", "Aplicar", "Appliquer", "Anwenden"),
    ("remove", "Remove", "Quitar", "Retirer", "Entfernen"),
    ("linear", "Linear", "Lineal", "Linéaire", "Linear"),
    ("radial", "Radial", "Radial", "Radial", "Radial"),
    // ---- adjustments grid + heading-row controls
    ("hue", "Hue", "Tono", "Teinte", "Farbton"),
    (
        "as_layer_on",
        "As layer: on",
        "Como capa: sí",
        "En calque : oui",
        "Als Ebene: an",
    ),
    (
        "as_layer_off",
        "As layer: off",
        "Como capa: no",
        "En calque : non",
        "Als Ebene: aus",
    ),
    ("gray", "Gray", "Gris", "Gris", "Grau"),
    ("blur", "Blur", "Desenfoque", "Flou", "Unschärfe"),
    ("sharpen", "Sharpen", "Nitidez", "Netteté", "Schärfen"),
    ("bright", "Bright+", "Brillo+", "Clarté+", "Hell+"),
    (
        "contrast",
        "Contrast+",
        "Contraste+",
        "Contraste+",
        "Kontrast+",
    ),
    ("saturate", "Saturate+", "Saturar+", "Saturer+", "Sättigen+"),
    ("flip_h", "Flip H", "Voltear H", "Miroir H", "Spiegeln H"),
    ("flip_v", "Flip V", "Voltear V", "Miroir V", "Spiegeln V"),
    ("rotate", "Rotate", "Girar", "Pivoter", "Drehen"),
    ("posterize", "Poster", "Poster", "Postér.", "Poster"),
    ("threshold", "Thresh", "Umbral", "Seuil", "Schwelle"),
    ("auto_levels", "AutoLv", "AutoNiv", "AutoNiv", "AutoTon"),
    ("emboss", "Emboss", "Relieve", "Relief", "Prägen"),
    ("edge", "Edge", "Borde", "Contour", "Kante"),
    ("pixelate", "Pixel", "Píxel", "Pixel", "Pixel"),
    // ---- image panel (resize / rename / canvas line)
    ("canvas", "Canvas", "Lienzo", "Toile", "Leinwand"),
    (
        "unsaved",
        "unsaved",
        "sin guardar",
        "non enregistré",
        "ungespeichert",
    ),
    ("width", "Width", "Ancho", "Largeur", "Breite"),
    ("height", "Height", "Alto", "Hauteur", "Höhe"),
    (
        "anchor_centre",
        "Anchor: centre",
        "Ancla: centro",
        "Ancre : centre",
        "Anker: Mitte",
    ),
    (
        "anchor_top_left",
        "Anchor: top-left",
        "Ancla: sup. izq.",
        "Ancre : haut-gauche",
        "Anker: oben links",
    ),
    (
        "apply_resize",
        "Apply resize",
        "Aplicar tamaño",
        "Appliquer taille",
        "Größe anwenden",
    ),
    ("rename", "Rename", "Renombrar", "Renommer", "Umbenennen"),
    // ---- brush dynamics sliders (opacity reuses `opacity`)
    (
        "velocity_thin",
        "Velocity thin",
        "Adelgazar vel.",
        "Affiner vitesse",
        "Tempo dünner",
    ),
    (
        "taper_in",
        "Taper in",
        "Entrada gradual",
        "Entrée progressive",
        "Anlauf",
    ),
    (
        "taper_out",
        "Taper out",
        "Salida gradual",
        "Sortie progressive",
        "Auslauf",
    ),
    (
        "stabilizer",
        "Stabilizer",
        "Estabilizador",
        "Stabilisateur",
        "Stabilisator",
    ),
    ("spacing", "Spacing", "Espaciado", "Espacement", "Abstand"),
    (
        "fill_tolerance",
        "Fill tolerance",
        "Tolerancia relleno",
        "Tolérance remplissage",
        "Fülltoleranz",
    ),
    (
        "gradient_angle",
        "Gradient angle",
        "Ángulo degradado",
        "Angle du dégradé",
        "Verlaufswinkel",
    ),
    // ---- text-tool controls
    ("bold", "Bold", "Negrita", "Gras", "Fett"),
    ("commit", "Commit", "Confirmar", "Valider", "Übernehmen"),
    ("cancel", "Cancel", "Cancelar", "Annuler", "Abbrechen"),
    ("edit", "Edit", "Editar", "Modifier", "Bearbeiten"),
    // ---- canvas chrome
    ("fit", "Fit", "Ajustar", "Ajuster", "Einpassen"),
    (
        "demo_artwork",
        "DEMO ARTWORK",
        "ARTE DEMO",
        "ART DÉMO",
        "DEMO-KUNST",
    ),
];

/// Translated chrome string for `key` in `language`
/// (primary subtag); English fallback for unknown
/// language or key.
pub fn tr(language: &str, key: &str) -> &'static str {
    for (k, en, es, fr, de) in STRINGS {
        if *k == key {
            return match language {
                "es" => es,
                "fr" => fr,
                "de" => de,
                _ => en,
            };
        }
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn chrome_strings_translate_with_english_fallback() {
        assert_eq!(tr("es", "open"), "Abrir");
        assert_eq!(tr("fr", "layers"), "Calques");
        assert_eq!(tr("fr", "colour"), "Couleur");
        assert_eq!(tr("de", "tool_eraser"), "Radierer");
        assert_eq!(tr("ja", "open"), "Open", "unknown language falls back");
        assert_eq!(tr("es", "no-such-key"), "");
    }

    #[test]
    fn catalog_is_complete_with_no_duplicate_keys() {
        let mut seen = HashSet::new();
        for (k, en, es, fr, de) in STRINGS {
            assert!(seen.insert(*k), "duplicate key {k}");
            assert!(
                !en.trim().is_empty()
                    && !es.trim().is_empty()
                    && !fr.trim().is_empty()
                    && !de.trim().is_empty(),
                "{k} missing a locale"
            );
            // Every key resolves in every supported locale.
            for lang in SUPPORTED_LANGUAGES {
                assert!(!tr(lang, k).is_empty(), "{k}/{lang}");
            }
        }
        assert!(STRINGS.len() >= 80, "depth catalog, got {}", STRINGS.len());
    }

    #[test]
    fn strict_locale_parse_accepts_regional_rejects_typos() {
        for (tag, want) in [
            ("en", "en"),
            ("es", "es"),
            ("fr", "fr"),
            ("de", "de"),
            ("FR", "fr"),
            ("fr-FR", "fr"),
            ("fr_FR.UTF-8", "fr"),
            ("de_DE@euro", "de"),
            ("es-ES.UTF-8", "es"),
        ] {
            assert_eq!(parse_supported_locale(tag), Some(want), "{tag}");
        }
        for tag in [
            "",
            " ",
            " en_US ",
            "ja",
            "ja_JP.UTF-8",
            "C",
            "POSIX",
            "123",
            "f",
            "fra",
            "fr--FR",
            "fr-",
            "-fr",
            "fr!",
            "fr_FR.UTF-8!",
            "fr@",
            "fr.",
            "en,fr",
        ] {
            assert_eq!(parse_supported_locale(tag), None, "{tag:?}");
        }
    }

    #[test]
    fn locale_precedence_cli_then_env_chain_then_english() {
        let env = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |var: &str| pairs.iter().find(|(k, _)| k == var).map(|(_, v)| v.clone())
        };
        // --locale beats every env source.
        assert_eq!(
            resolve_language(
                Some("de"),
                env(&[("CRABBY_PAINT_LOCALE", "fr"), ("LANG", "es_ES.UTF-8")])
            )
            .unwrap(),
            "de"
        );
        // Each env source beats the ones after it.
        let chain = [
            ("CRABBY_PAINT_LOCALE", "fr", "fr"),
            ("CRABBY_LOCALE", "de", "de"),
            ("CRABBY_LANG", "es", "es"),
            ("LC_ALL", "en_US.UTF-8", "en"),
            ("LANG", "fr_FR.UTF-8", "fr"),
        ];
        for (i, (var, _, want)) in chain.iter().enumerate() {
            let pairs: Vec<(&str, &str)> = chain[i..].iter().map(|(k, v, _)| (*k, *v)).collect();
            assert_eq!(
                resolve_language(None, env(&pairs)).unwrap(),
                *want,
                "{var} should win over later sources"
            );
        }
        // Nothing set: English.
        assert_eq!(resolve_language(None, env(&[])).unwrap(), "en");
        // Lenient env: unsupported/malformed/empty values
        // fall through to the next source, then English.
        assert_eq!(
            resolve_language(
                None,
                env(&[
                    ("CRABBY_PAINT_LOCALE", "ja_JP.UTF-8"),
                    ("CRABBY_LOCALE", ""),
                    ("LC_ALL", "C.UTF-8"),
                    ("LANG", "fr_FR.UTF-8"),
                ])
            )
            .unwrap(),
            "fr"
        );
        assert_eq!(
            resolve_language(None, env(&[("LANG", "ja_JP.UTF-8")])).unwrap(),
            "en"
        );
        // Strict CLI: unsupported/malformed is an error
        // naming the value and the supported set.
        for tag in ["ja", "", "fr!"] {
            let err = resolve_language(Some(tag), env(&[("LANG", "fr")])).unwrap_err();
            assert!(err.contains("--locale"), "{err}");
            assert!(err.contains("en, es, fr, de"), "{err}");
        }
    }
}
