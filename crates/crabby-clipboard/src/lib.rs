//! Crabby Clipboard core: clipboard history with kind
//! detection, sensitive-entry masking, pinning, dedupe,
//! search, persistence (sensitive entries never written), and
//! a semantic agent API with permissions and audit,
//! JSON/CSV/text import/export (sensitive entries are never
//! exported and never imported), rich-format handling (HTML
//! sanitisation, RTF conversion, image-header metadata) and
//! transform pipelines with dry-run previews, and history
//! intelligence (near-duplicate analysis, retention
//! forecasting, search diagnostics, detailed reporting and
//! conversion-fidelity reports), and share-safety depth
//! (redaction policies, snippet templates, format
//! negotiation, import-conflict planning), extra codecs
//! (base32/58, Ascii85, quoted-printable, punycode, HTML
//! entities), structured conversions (CSV/JSON/Markdown
//! tables, XML, INI), text metrics/readability, tag
//! collections with ranked search, diff/merge, retention
//! and sync planners, MIME negotiation, a11y
//! announcements, and Leap-7 depth: usage analytics with
//! forecasting, deep content classification, retention-policy
//! simulation, privacy auditing, multi-format bundle
//! packaging/verification, three-way sync-conflict
//! resolution, transformation-recipe validation, and
//! screen-reader announcement planning for shell surfaces,
//! and Leap-8 depth: history forensics (sessions, gaps,
//! bursts, re-copy chains), a content-addressed dedupe
//! index (shingling, SimHash, MinHash, LSH), interchange
//! formats (CF_HTML, uri-list, image containers), and a
//! redaction vault (checksum-validated spans, reversible
//! tokens that never store originals), and Leap-9 depth:
//! smart paste planning per destination (terminal/formula/
//! tracking/bidi safety, multi-entry sequences), grid
//! profiling/rendering/reshaping over structured tables,
//! and value conversion (colours with WCAG contrast,
//! dates/durations, URL dissection, unit quantities), and
//! Leap-10 depth: a boolean/field query language with
//! scored explanations, bulk-curation planning with a
//! bounded undo/redo journal, capture/watcher policy
//! simulation (echo/debounce/rate-limit decisions), and a
//! provenance lineage graph with prune planning, and
//! Leap-11 depth: content-addressed storage planning
//! (chunking/dedupe, tiers, quota eviction, compaction,
//! Merkle scrub), cross-device sync protocol planning
//! (vector clocks, tombstones, delta batching, backoff,
//! clock-skew guard), data-loss-prevention policy
//! planning (rules, floors, linting, simulation),
//! frecency ranking with diversity re-ranking and
//! profile comparison, and script/language detection
//! with directionality and homoglyph hygiene, and
//! Leap-12 depth: safe Markdown conversion/outline/link
//! audit, vCard/iCalendar card parsing/rendering,
//! typo-tolerant fuzzy search with suggestions,
//! cross-device handoff planning (channels, frames,
//! resume), and retention scheduling (per-kind TTLs,
//! grace, quiet hours, pin review), and Leap-13 depth:
//! payload compression (LZ77 + length-limited Huffman
//! container), cron expression parsing/projection with
//! collision scans, braille/Morse/NATO transcription for
//! accessibility and dictation, and structured-data
//! conversion (JSON/YAML/TOML subsets) with JSONPath-lite
//! queries, and Leap-14 depth: HTML/RTF table and list
//! extraction to Markdown/CSV/TSV, PNG chunk + JPEG EXIF
//! metadata with pixel statistics, smart-paste transforms
//! (URL cleaning, dedent/reindent, wrap/unwrap, smart
//! punctuation pipelines), BM25 ranked search with typo
//! expansion, and conflict-free CRDT history merge with
//! tombstones, and Leap-15 depth: temporal rhythm
//! analytics (hour-of-week, kind-transition Markov chain,
//! inter-arrival percentiles, streaks), TF-IDF topic
//! extraction with co-occurrence, line-containment
//! clustering with keeper recommendation, snapshot-diff
//! auditing, encoding forensics with repair plans, and
//! value-density eviction simulation, and Leap-16 depth:
//! shell-command parsing with a report-only paste-safety
//! lint, link inventory with canonicalisation and domain
//! census, a tagging-rules engine with dry-run preview,
//! log-template mining with error bursts, embedded-payload
//! forensics (base64/hex/data-URI sniffing that never
//! returns decoded content), and date-mention extraction
//! with a history agenda, and Leap-17 depth: numeric-series
//! statistics from prose, identifier inventory with
//! checksum validation (DOI/ISBN/ISSN/ORCID/SemVer, masked
//! UUID), network-address inventory with scope/subnet maths
//! and masked host parts, geographic-coordinate extraction
//! with rounded reporting and haversine path maths, a
//! keys-only dotenv lint that refuses secret-shaped values,
//! and a report-only SQL snippet inventory/lint that counts
//! literals without quoting them, and Leap-18 depth:
//! unified-diff inventory/lint (line content never
//! reported), HTTP message inventory/lint (header values
//! never stored, credential headers refuse the input),
//! JSON schema inference with cross-entry merging (string
//! values contribute only length/format shape), file-path
//! inventory with home-user masking, and CSS inventory
//! with selector specificity (values contribute only
//! shape counts). Sensitive entries are excluded from
//! every Leap-15/16/17/18 subsystem before any scanning,
//! with no withheld count reported; Leap-18 history scans
//! additionally charge sensitivity-scan and parse work
//! against byte budgets, and Leap-19 depth: regex pattern
//! inventory/safety lint (pattern text never reported),
//! package-manifest auditing (Cargo/npm/pip/Go; script
//! bodies and external targets never stored, secret-shaped
//! keys refuse the input), a word n-gram sequence model
//! with continuations, Markdown code-fence inventory with
//! a language census (code content never reported), and
//! keyboard-shortcut chord inventory/canonicalisation.
//! Sensitive entries are excluded from every Leap-19
//! subsystem before any scanning, with no withheld count
//! reported and sensitivity/parse work charged against
//! byte budgets before scanning, and Leap-20 depth:
//! git-log inventory (subjects/authors never stored),
//! Dockerfile lint (RUN bodies and ENV/ARG values never
//! stored, secret-shaped keys refuse the input),
//! semantic-version range algebra (caret/tilde/x/hyphen
//! ranges, intersection, prerelease admission), SPDX
//! license-expression parsing with minimal satisfying
//! sets and allow-list evaluation, SVG inventory (text
//! and reference values never stored), and BibTeX
//! inventory (titles/authors/identifier values never
//! stored). Sensitive entries are excluded from every
//! Leap-20 subsystem before any scanning, with no
//! withheld count reported and sensitivity/parse work
//! charged against byte budgets before scanning, and
//! Leap-21 depth: QR payload inventory, systemd unit
//! lint, crontab-file inventory, CSV dialect/schema
//! inference, JSON-Schema validation subset, and
//! email-header inventory, and Leap-22 depth:
//! INI/gitconfig, Makefile and DNS zone-file inventory
//! plus GraphQL, Protocol Buffers and Prometheus
//! exposition inventory, and Leap-23 depth: OpenAPI,
//! Kubernetes, Terraform, nginx, chess PGN and SRT/WebVTT
//! subtitle inventory. All Leap-21/22/23 subsystems are
//! report-only, exclude sensitive entries before scanning
//! with no withheld count, and charge sensitivity/parse
//! work against byte budgets. Every Leap-17..23 subsystem
//! is wired into the agent facade (`inventory_entry` /
//! `inventory_census`, plus schema verbs) and the CLI
//! (`--census <kind>`), returning content-free summary
//! lines / normalised censuses only.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! captures/copies through the platform clipboard and renders
//! on the shared Crabby UI engine.
//!
//! Honest limits: no background watcher (capture is on-demand
//! or poll-while-open), secret detection is heuristic, the
//! store file and its last-good backup are plain text, and
//! the agent API is a library facade, not a network endpoint.

pub mod agent;
pub mod analytics;
pub mod announce;
pub mod bundle;
pub mod capture;
pub mod cards;
pub mod codec;
pub mod collections;
pub mod compress;
pub mod convert;
pub mod crdtmerge;
pub mod cronlite;
pub mod dataquery;
pub mod dlp;
pub mod exchange;
pub mod fingerprint;
pub mod forensics;
pub mod frecency;
pub mod fuzzy;
pub mod grid;
pub mod handoff;
pub mod i18n;
pub mod imagemeta;
pub mod insights;
pub mod interchange;
pub mod journal;
pub mod langdetect;
pub mod leap15;
pub mod leap16;
pub mod leap17;
pub mod leap18;
pub mod leap19;
pub mod leap20;
pub mod leap21;
pub mod leap22;
pub mod leap22_formats;
pub mod leap23;
pub mod lineage;
pub mod markdown;
pub mod metrics;
pub mod mime;
pub mod model;
pub mod paste;
pub mod persist;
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
pub mod query;
pub mod ranksearch;
pub mod rich;
pub mod schedule;
pub mod share;
pub mod smartpaste;
pub mod storage;
pub mod structured;
pub mod syncproto;
pub mod tables;
pub mod transcribe;
pub mod transform;
pub mod vault;
pub use crabby_suite_ui::png;

pub use agent::{
    inventory_census_history, inventory_entry_summary, ActionInfo, AgentApi, AgentPermissions,
    AuditEntry, EntryView, InsightsBundle, InventoryCensus, InventoryKind,
};
pub use convert::{
    color_report, color_report_for_entry, contrast_ratio, convert_entry_value, convert_quantity,
    datetime_report, datetime_report_for_entry, detect_value_kind, format_duration,
    format_duration_iso8601, format_iso8601, format_long_date, parse_color, parse_datetime,
    parse_duration, parse_quantity, parse_url, quantity_report, quantity_report_for_entry,
    url_report, url_report_for_entry, wcag_grade, ColorReport, DatetimeReport, Dimension, Quantity,
    QuantityReport, Rgba, UrlParts, UrlReport, ValueKind, MAX_VALUE_BYTES,
};
pub use exchange::{
    export_history, import_into, ExportFormat, ExportOutcome, ImportReport, MAX_IMPORT_BYTES,
    MAX_IMPORT_ENTRIES,
};
pub use grid::{
    convert_entry_grid, dedupe_grid, grid_to_aligned_text, grid_to_html, grid_to_json_records,
    parse_grid_number, profile_grid, render_grid, select_grid_columns, sort_grid, transpose_grid,
    GridColumnProfile, GridColumnType, GridConversion, GridFormat, MAX_GRID_OUTPUT_BYTES,
};
pub use insights::{
    conversion_report_for_entry, explain_match, explain_query, history_report,
    html_sanitize_report, near_duplicates, normalize_for_dedupe, plain_to_rtf_roundtrip_report,
    retention_forecast, rtf_to_text_report, similarity_score, Bucket, ConversionKind,
    ConversionReport, ExpiryEvent, HistoryReport, KindStats, MatchExplanation, NearDuplicateGroup,
    NearDuplicateReport, QueryExplanation, QueryTerm, QueryTermKind, RetentionForecast,
    SourceStats, DEFAULT_SIMILARITY_THRESHOLD, MAX_ANALYSIS_ENTRIES,
};
pub use model::{
    classify, demo_history, looks_sensitive, masked_preview, relative_time, AddOutcome, Entry,
    EntryKind, History, HistoryStats, RetentionPolicy, Source, DEFAULT_BYTE_BUDGET,
    MAX_ENTRY_BYTES,
};
pub use paste::{
    plan_paste, plan_paste_sequence, plan_paste_text, strip_ansi_escapes, strip_tracking_params,
    PastePlan, PasteRisk, PasteSequenceOptions, PasteSequencePlan, PasteTarget, PasteWarning,
    SequenceSeparator, MAX_PASTE_BYTES, MAX_SEQUENCE_ENTRIES,
};
pub use persist::{
    backup_path, deserialize_history, deserialize_history_with_report, load_history,
    load_history_for_session, load_history_with_report, save_history, serialize_history,
    LoadReport, SessionLoad, MAX_STORE_BYTES, MAX_STORE_ENTRIES,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use rich::{
    extract_html_links, image_dedupe_key, image_fingerprint, looks_like_rtf, plain_text_to_rtf,
    rtf_to_plain_text, sanitize_html, sniff_image, ImageFormat, ImageInfo,
};
pub use share::{
    apply_import_plan, expand_template, negotiate_format, plan_import_conflicts, redact_entry,
    redact_text, template_variables, ConflictKind, ImportApplyReport, ImportCandidate,
    ImportConflictPolicy, ImportPlan, MaskStyle, NearDuplicateAction, NegotiatedPayload,
    PlannedAction, PlannedCandidate, RedactionCategory, RedactionPolicy, RedactionReport,
    RedactionSpan, ShareFormat, TargetCaps, TemplateVariable, MAX_PLAN_CANDIDATES,
    MAX_TEMPLATE_BYTES, MAX_TEMPLATE_VALUES, MAX_TEMPLATE_VARIABLES,
};
pub use transform::{
    apply as apply_transform, apply_pipeline, apply_text, parse_pipeline, pipeline_spec,
    preview_pipeline, preview_pipeline_text, PipelinePreview, PipelineStepPreview, Transform,
};

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub use codec::{
    ascii85_decode, ascii85_encode, base32_decode, base32_encode, base32hex_decode,
    base32hex_encode, base58_decode, base58_encode, decode_looks_sensitive, html_entities_decode,
    html_entities_encode, idna_label_decode, idna_label_encode, punycode_decode, punycode_encode,
    quoted_printable_decode, quoted_printable_encode, MAX_BASE58_BYTES, MAX_CODEC_INPUT_BYTES,
    MAX_CODEC_OUTPUT_BYTES,
};
pub use collections::{
    announce, diff_entries, diff_lines, entry_fingerprint, merge_entries, normalize_tag,
    plan_retention, plan_sync, ranked_search, sync_records, ClipboardOp, Collections, DiffLine,
    MergeStrategy, PlannedExpiry, RankedHit, RetentionRules, SyncAction, SyncRecord,
};
pub use metrics::{
    count_syllables, entry_metrics, entry_top_words, text_metrics, top_words, TextMetrics,
};
pub use mime::{
    canonicalize_mime, extension_for, mime_for_extension, negotiate_mime, parse_accept,
    same_format, AcceptEntry, MimeType, NegotiatedMime,
};
pub use structured::{
    delimited_to_json, delimited_to_markdown, detect_delimiter, entry_delimited_to_json,
    entry_ini_to_json, entry_json_to_csv, entry_xml_pretty, ini_to_json, json_to_csv,
    json_to_table, markdown_to_csv, markdown_to_table, parse_delimited, parse_ini, parse_table,
    table_to_delimited, table_to_json, table_to_markdown, xml_minify, xml_pretty, Delimiter, Table,
};

pub use analytics::{
    classify_deep, classify_entry, privacy_audit, rank_simulations, simulate_policies,
    usage_analytics, Classification, ContentClass, DayForecast, PolicySimulation, PrivacyAudit,
    PrivacyFinding, PrivacyFindingKind, SimulatedPolicy, UsageAnalytics, BURST_MIN_ENTRIES,
    FORECAST_DAYS, MAX_ANALYTICS_ENTRIES, MAX_CLASSIFY_SCAN_BYTES, MAX_SIMULATED_POLICIES,
};
pub use announce::{
    audit_focus_order, plan_announcements, render_event, sanitize_spoken, AnnounceConfig,
    AnnounceEvent, AnnouncementPlan, FocusAudit, PlannedAnnouncement, Priority, ShellSurface,
    TimedEvent, Verbosity, MAX_ANNOUNCE_CHARS, MAX_ANNOUNCE_EVENTS,
};
pub use bundle::{
    crc32, diff_bundles, fnv1a64, pack_bundle, parse_bundle, resolve_sync, serialize_bundle,
    unpack_bundle, validate_recipe, validate_recipes, verify_bundle, Bundle, BundleCandidate,
    BundleDiff, BundleEntry, BundlePayload, BundleVerification, Checksum, Recipe, RecipeIssue,
    RecipeIssueKind, RecipeReport, Representation, SyncDecision, SyncPlan, SyncResolution,
    SyncSide, BUNDLE_HEADER, MAX_BUNDLE_BYTES, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_PAYLOAD_BYTES,
    MAX_BUNDLE_REPRESENTATIONS, MAX_RECIPES, MAX_SYNC_RECORDS,
};

pub use fingerprint::{
    dedupe_clusters, hamming_distance, jaccard, minhash_estimate, minhash_signature, shingle_set,
    simhash, tokenize, ClusterReport, ContentAddress, DedupeCluster, DedupeIndex, DedupeMatch,
    IndexedEntry, DEFAULT_CLUSTER_THRESHOLD, DEFAULT_SHINGLE_WIDTH, LSH_BANDS, LSH_ROWS,
    MAX_INDEX_ENTRIES, MINHASH_PERMUTATIONS,
};
pub use forensics::{
    normalize_for_chain, reconstruct_timeline, Burst, DuplicateChain, ForensicConfig, IdleGap,
    InterArrival, Session, TimelineAnomaly, TimelineReport, DEFAULT_BURST_MIN_ENTRIES,
    DEFAULT_BURST_WINDOW_SECS, DEFAULT_GAP_REPORT_SECS, DEFAULT_SESSION_GAP_SECS,
    MAX_FORENSIC_ENTRIES,
};
pub use interchange::{
    build_cf_html, build_uri_list, inspect_image_container, parse_cf_html,
    parse_gnome_copied_files, parse_uri_list, uri_list_for_entry, CfHtml, ContainerItem,
    FileDropAction, GnomeCopiedFiles, ImageContainer, ParsedUri, UriKind, UriList,
    MAX_CONTAINER_ITEMS, MAX_INTERCHANGE_BYTES, MAX_URIS,
};
pub use vault::{
    btc_base58check_form, btc_bech32_form, card_brand, eth_address_case, eth_checksum_valid,
    eth_checksummed, iban_valid, jwt_alg_label, keccak256, nino_valid, redaction_plan_for_entry,
    restore_text, scan_text, sha256, ssn_parts_valid, tokenize_entry, tokenize_text, RedactionPlan,
    TokenizedText, Validation, VaultEntry, VaultKind, VaultSpan, MAX_VAULT_SPANS,
};

pub use capture::{
    next_poll_interval_ms, simulate_capture, CaptureConfig, CaptureDecision, CaptureDecisionKind,
    CaptureReport, CaptureStats, Observation, SizeBucket, MAX_OBSERVATIONS,
};
pub use journal::{
    plan_bulk, BulkAction, BulkDisposition, BulkPlan, BulkStep, Journal, JournalOp, JournalReport,
    MAX_BULK_IDS, MAX_JOURNAL_OPS,
};
pub use lineage::{
    DerivationKind, Lineage, LineageEdge, LineageNode, LineageSummary, MergeReport,
    MAX_LINEAGE_EDGES, MAX_LINEAGE_NODES,
};
pub use query::{
    evaluate_entry, parse_query, query_help, search_history, search_history_parsed, FieldFilter,
    QueryHit, QueryNode, QueryReport, MAX_QUERY_CLAUSES, MAX_QUERY_HITS,
};

pub use dlp::{
    balanced_policy, compare_policies, destination_matrix, lint_policy, permissive_policy,
    preset_policy, simulate_policy, strict_policy, Channel, Destination, DlpAction, DlpDecision,
    DlpPolicy, DlpReason, DlpRule, DlpSimulation, LintFinding, LintKind, PolicyComparison,
    MAX_DLP_ENTRIES, MAX_DLP_RULES,
};
pub use frecency::{
    compare_profiles, kind_prior, project_ranking, rank_diverse, rank_frecency, score_entry,
    staleness_report, DiverseRank, FrecencyWeights, ProfileComparison, RankMover, RankProjection,
    RankedEntry, ScoreFactors, StaleCandidate, StalenessReport, MAX_FRECENCY_ENTRIES,
    MAX_FRECENCY_RANKS,
};
pub use langdetect::{
    analyze_entry, analyze_text, count_bidi_controls, guess_language, hygiene_report,
    language_distribution, paste_direction, script_census, script_of, HygieneReport, Language,
    LanguageDistribution, LanguageGuess, LanguageReport, PasteDirection, Script, ScriptCensus,
    MAX_LANG_ENTRIES, MAX_LANG_SCAN_BYTES,
};
pub use storage::{
    compare_quota_policies, merkle_root, merkle_root_hex, plan_chunks, plan_compaction,
    plan_entry_chunks, plan_quota, plan_scrub, plan_storage, tier_for, verify_merkle_root, Chunk,
    ChunkConfig, ChunkPlan, ChunkStrategy, CompactionPlan, EntryStorage, EvictionPolicy, QuotaPlan,
    ScrubPlan, StoragePlan, StorageTier, TierPolicy, TierTotals, MAX_CHUNKS, MAX_STORAGE_ENTRIES,
};
pub use syncproto::{
    assess_clock_skew, backoff_schedule, backoff_total_ms, manifest_from_history,
    plan_conflict_resolutions, plan_delta, validate_device_id, ClockOrder, ConflictResolution,
    ConflictStrategy, DeltaAction, DeltaConfig, DeltaPlan, DeltaStep, Manifest, ManifestEntry,
    SkewAssessment, SkewVerdict, TransferBatch, VectorClock, MAX_MANIFEST_ENTRIES,
};

pub use cards::{
    card_summary_for_entry, detect_card, event_for_entry, parse_card_datetime, parse_icalendar,
    parse_rrule, parse_vcard, render_icalendar, render_vcard, vcard_for_entry, CalendarEvent,
    CardDateTime, CardKind, Recurrence, VCard, MAX_CARD_INPUT_BYTES,
};
pub use fuzzy::{
    classify_term, damerau_levenshtein, edit_budget, explain_fuzzy, fuzzy_search, soundex,
    suggest_terms, FuzzyHit, FuzzyReport, Suggestion, TermMatch, MAX_FUZZY_HITS,
};
pub use handoff::{
    build_frames, compare_channels, plan_handoff, plan_resume, verify_frames, HandoffChannel,
    HandoffFrame, HandoffPlan, PlannedEntry, ResumePlan, SkipReason, MAX_HANDOFF_FRAMES,
};
pub use markdown::{
    audit_links, audit_links_for_entry, convert_entry_markdown, heading_census, heading_slug,
    html_to_markdown, is_safe_destination, markdown_outline, markdown_to_html, markdown_to_plain,
    outline_for_entry, HeadingCensus, LinkAudit, LinkReport, MarkdownConversion, Outline,
    OutlineHeading, MAX_MARKDOWN_INPUT_BYTES,
};
pub use schedule::{
    compare_schedules, defer_out_of_quiet, in_quiet_hours, next_prune_instants, schedule_entry,
    schedule_report, DayBucket, EntrySchedule, PolicyOutcome, RuleScope, ScheduleComparison,
    SchedulePolicy, ScheduleReport, Stage, TtlRule, MAX_PROJECTION_DAYS,
};

pub use compress::{
    compress_bytes, compress_entry, compress_text, decompress_bytes, decompress_to_text,
    history_compression_report, CompressMode, CompressReport, HistoryCompressionReport,
    MAX_COMPRESS_INPUT_BYTES, MAX_DECOMPRESS_OUTPUT_BYTES,
};
pub use cronlite::{
    cron_collisions, cron_report_for_entry, CronCollision, CronCollisionReport, CronExpr,
    CronGapStats, CronReport, MAX_CRON_NEXT,
};
pub use dataquery::{
    convert_data, convert_entry_data, detect_format, emit_data, parse_data, parse_json, parse_toml,
    parse_yaml, query_data, query_entry_data, DataFormat, DataQueryHit, DataQueryOutcome,
    DataValue, ParseOutcome, MAX_DATA_INPUT_BYTES, MAX_QUERY_RESULTS,
};
pub use transcribe::{
    from_braille, from_morse, from_nato, morse_timing, spoken_form, to_braille, to_morse, to_nato,
    transcribe_entry, transcribe_text, MorseTiming, TranscribeMode, Transcription,
    MAX_TRANSCRIBE_BYTES,
};

pub use crdtmerge::{
    apply_merge, content_key, merge_preview, merge_replicas, MergeOutcome,
    MergeReport as CrdtMergeReport, ReplicaState, Tombstone,
};
pub use imagemeta::{
    crc32 as png_crc32, image_meta_report, jpeg_metadata, pixel_stats, png_metadata, ExifSummary,
    ImageMetaReport, JpegMeta, PixelStats, PngChunk, PngMeta,
};
pub use ranksearch::{
    bm25_search, suggest_terms as bm25_suggest_terms, tokenize as bm25_tokenize, Bm25Hit,
    Bm25Index, Bm25Report, TermContribution,
};
pub use smartpaste::{
    ascii_punctuation, clean_url, clean_urls_in_text, dedent, indent_report, reindent,
    run_pipeline, smart_punctuation, smart_transform_entry, unwrap_paragraphs, wrap_paragraphs,
    CleanedUrl, IndentReport, PipelineReport, SmartStep,
};
pub use tables::{
    decode_entities, entry_tables, extract_html_list, extract_html_tables, extract_rtf_table,
    list_to_markdown, table_report, ExtractedTable, ListItem, TableReport,
};

pub use leap15::{
    compare_eviction_policies, containment_between, containment_clusters, encoding_census,
    encoding_repair_plan, encoding_report, encoding_report_text, entry_keywords,
    entry_value_points, predict_next_kind, rhythm_report, rhythm_summary_lines, simulate_eviction,
    snapshot_diff, snapshot_diff_lines, topic_report, topic_terms, weekday_label,
    ContainmentCluster, ContainmentEdge, ContainmentRelation, ContainmentReport, EncodingCensus,
    EncodingIssue, EncodingReport, EncodingVerdict, EvictionBudget, EvictionPolicyKind,
    EvictionSimulation, InterArrivalStats, KindTopics, LineEnding, NextKindPrediction, RepairStep,
    RhythmReport, SnapshotChange, SnapshotDiff, SnapshotFlag, TermPair, TopicReport, TopicTerm,
    MAX_CONTAINMENT_ENTRIES, MAX_LEAP15_ENTRIES, MAX_LEAP15_LISTED, MAX_LEAP15_SCAN_BYTES,
};

pub use leap16::{
    agenda_history, extract_date_mentions_entry, extract_date_mentions_text, extract_links_entry,
    extract_links_text, link_census_history, lint_tag_rules, log_census_history, log_report_entry,
    log_report_text, payload_census_history, preview_tag_rules, scan_payloads_entry,
    scan_payloads_text, shell_lint_entry, shell_lint_history, shell_lint_text,
    tag_proposal_for_entry, AgendaItem, AgendaReport, DateMention, DomainCount, EmbeddedPayload,
    EntryTagProposal, ExtractedLink, LinkCensus, LinkFlag, LinkInventory, LinkKind, LogBurst,
    LogCensus, LogLevel, LogReport, LogTemplate, MentionKind, PayloadCensus, PayloadEncoding,
    PayloadKind, PayloadReport, ShellFinding, ShellFindingKind, ShellHistoryHit,
    ShellHistoryReport, ShellLintReport, ShellSegment, ShellSeverity, ShellVerdict, TagMatcher,
    TagPreview, TagRule, TagRuleHit, TagRuleIssue, TagRuleIssueKind, MAX_LEAP16_ENTRIES,
    MAX_LEAP16_LISTED, MAX_LEAP16_SCAN_BYTES, MAX_LOG_LINES, MAX_PAYLOAD_DECODED_BYTES,
    MAX_RULE_MATCHERS, MAX_RULE_TAGS, MAX_SHELL_SEGMENTS, MAX_SHELL_TOKENS, MAX_TAG_RULES,
};

pub use leap17::{
    env_census_history, env_lint_entry, env_lint_text, env_summary_lines, geo_census_history,
    geo_report_entry, geo_report_text, geo_summary_lines, haversine_km, identifier_census_history,
    identifier_report_entry, identifier_report_text, identifier_summary_lines,
    isbn10_checksum_valid, isbn13_checksum_valid, issn_checksum_valid, network_census_history,
    network_report_entry, network_report_text, network_summary_lines, numeric_census_history,
    numeric_report_entry, numeric_report_text, numeric_summary_lines, orcid_checksum_valid,
    sql_census_history, sql_report_entry, sql_report_text, sql_summary_lines, EnvCensus,
    EnvEntryInfo, EnvIssueKind, EnvQuote, EnvReport, EnvValueLen, GeoBBox, GeoCensus, GeoPoint,
    GeoReport, HistogramBucket, Identifier, IdentifierCensus, IdentifierKind, IdentifierReport,
    MonotonicKind, NetworkAddress, NetworkCensus, NetworkKind, NetworkReport, NetworkScope,
    NumericCensus, NumericHit, NumericReport, SqlCensus, SqlFindingKind, SqlPlaceholderStyle,
    SqlReport, SqlStatementInfo, SqlStatementKind, MAX_ENV_LINES, MAX_GEO_POINTS,
    MAX_HISTOGRAM_BUCKETS, MAX_LEAP17_ENTRIES, MAX_LEAP17_LISTED, MAX_LEAP17_SCAN_BYTES,
    MAX_LEAP17_TOKENS, MAX_SERIES_MAGNITUDE, MAX_SERIES_NUMBERS, MAX_SQL_STATEMENTS,
    MAX_SQL_TOKENS,
};

pub use leap18::{
    css_census_history, css_report_entry, css_report_text, css_summary_lines, http_census_history,
    http_report_entry, http_report_text, http_summary_lines, json_schema_census_history,
    json_schema_entry, json_schema_summary_lines, json_schema_text, patch_census_history,
    patch_report_entry, patch_report_text, patch_summary_lines, path_census_history,
    path_report_entry, path_report_text, path_summary_lines, CssCensus, CssFindingKind, CssHit,
    CssReport, CssSelectorInfo, HttpBodyShape, HttpCensus, HttpFindingKind, HttpHit,
    HttpMessageKind, HttpReport, JsonPathInfo, JsonSchemaCensus, JsonSchemaHit, JsonSchemaReport,
    JsonStringFormat, JsonType, PatchCensus, PatchFile, PatchFileKind, PatchFindingKind, PatchHit,
    PatchReport, PathCensus, PathHit, PathInfo, PathKind, PathReport, MAX_CSS_DECLARATIONS,
    MAX_CSS_RULES, MAX_CSS_SELECTORS, MAX_HTTP_HEADERS, MAX_JSON_DEPTH, MAX_JSON_NODES,
    MAX_JSON_PATHS, MAX_LEAP18_ENTRIES, MAX_LEAP18_EXAMINED, MAX_LEAP18_LINES, MAX_LEAP18_LISTED,
    MAX_LEAP18_PARSE_BYTES, MAX_LEAP18_SCAN_BYTES, MAX_LEAP18_SENSITIVITY_SCAN_BYTES,
    MAX_PATCH_FILES, MAX_PATHS,
};

pub use leap19::{
    canonicalize_shortcut_text, fence_census_history, fence_report_entry, fence_report_text,
    fence_summary_lines, manifest_census_history, manifest_report_entry, manifest_report_text,
    manifest_summary_lines, ngram_census_history, ngram_continuations_text, ngram_report_entry,
    ngram_report_text, ngram_summary_lines, regex_census_history, regex_report_entry,
    regex_report_text, regex_summary_lines, shortcut_census_history, shortcut_report_entry,
    shortcut_report_text, shortcut_summary_lines, ChordInfo, Continuation, FenceBlock, FenceCensus,
    FenceHit, FenceKind, FenceReport, LanguageCount, ManifestCensus, ManifestDependency,
    ManifestFindingKind, ManifestHit, ManifestKind, ManifestReport, NgramCensus, NgramCount,
    NgramReport, PinKind, RegexCensus, RegexFindingKind, RegexHit, RegexReport, RegexVerdict,
    ShortcutCensus, ShortcutFindingKind, ShortcutHit, ShortcutReport, TermCount, MAX_FENCE_BLOCKS,
    MAX_LEAP19_ENTRIES, MAX_LEAP19_EXAMINED, MAX_LEAP19_LISTED, MAX_LEAP19_PARSE_BYTES,
    MAX_LEAP19_SCAN_BYTES, MAX_LEAP19_SENSITIVITY_SCAN_BYTES, MAX_MANIFEST_DEPS,
    MAX_NGRAM_DISTINCT, MAX_NGRAM_TOKENS, MAX_REGEX_CHARS, MAX_REGEX_DEPTH, MAX_SHORTCUT_CHORDS,
};

pub use leap20::{
    bib_census_history, bib_report_entry, bib_report_text, bib_summary_lines,
    docker_census_history, docker_report_entry, docker_report_text, docker_summary_lines,
    git_log_census_history, git_log_report_entry, git_log_report_text, git_log_summary_lines,
    parse_sem_version, semver_census_history, semver_range_intersect_text,
    semver_range_report_entry, semver_range_report_text, semver_satisfies_text,
    semver_summary_lines, spdx_census_history, spdx_evaluate_text, spdx_report_entry,
    spdx_report_text, spdx_summary_lines, svg_census_history, svg_report_entry, svg_report_text,
    svg_summary_lines, BibCensus, BibFindingKind, BibHit, BibReport, DockerCensus,
    DockerFindingKind, DockerHit, DockerReport, DockerStage, GitCensus, GitFindingKind, GitHit,
    GitLogReport, SemVersion, SemverCensus, SemverHit, SemverRangeReport, SpdxCensus, SpdxClass,
    SpdxHit, SpdxReport, SvgCensus, SvgFindingKind, SvgHit, SvgReport, MAX_BIB_ENTRIES,
    MAX_DOCKER_INSTRUCTIONS, MAX_GIT_COMMITS, MAX_LEAP20_ENTRIES, MAX_LEAP20_EXAMINED,
    MAX_LEAP20_LISTED, MAX_LEAP20_PARSE_BYTES, MAX_LEAP20_SCAN_BYTES,
    MAX_LEAP20_SENSITIVITY_SCAN_BYTES, MAX_RANGE_ALTERNATIVES, MAX_RANGE_COMPARATORS,
    MAX_SPDX_CHOICES, MAX_SPDX_NODES, MAX_SVG_ELEMENTS, MAX_SVG_PATH_COMMANDS,
};

pub use leap21::{
    crontab_census_history, crontab_report_entry, crontab_report_text, crontab_summary_lines,
    csv_census_history, csv_report_entry, csv_report_text, csv_summary_lines, email_census_history,
    email_report_entry, email_report_text, email_summary_lines, qr_census_history, qr_report_entry,
    qr_report_text, qr_summary_lines, schema_census_history, schema_summary_lines,
    schema_validate_entry, schema_validate_text, systemd_census_history, systemd_report_entry,
    systemd_report_text, systemd_summary_lines, CrontabCensus, CrontabFindingKind, CrontabHit,
    CrontabReport, CsvCensus, CsvColumn, CsvColumnType, CsvFindingKind, CsvHit, CsvReport,
    EmailCensus, EmailFindingKind, EmailHeaderReport, EmailHit, QrCensus, QrFindingKind, QrHit,
    QrPayloadKind, QrReport, SchemaCensus, SchemaError, SchemaHit, SchemaValidationReport,
    SystemdCensus, SystemdFindingKind, SystemdHit, SystemdReport, MAX_CRONTAB_JOBS,
    MAX_CSV_COLUMNS, MAX_CSV_ROWS, MAX_EMAIL_HEADERS, MAX_LEAP21_ENTRIES, MAX_LEAP21_EXAMINED,
    MAX_LEAP21_LISTED, MAX_LEAP21_PARSE_BYTES, MAX_LEAP21_SCAN_BYTES,
    MAX_LEAP21_SENSITIVITY_SCAN_BYTES, MAX_QR_FIELDS, MAX_SCHEMA_ERRORS, MAX_SYSTEMD_DIRECTIVES,
};

pub use leap22::{
    ini_census_history, ini_report_entry, ini_report_text, ini_summary_lines, make_census_history,
    make_report_entry, make_report_text, make_summary_lines, zone_census_history,
    zone_report_entry, zone_report_text, zone_summary_lines, IniCensus, IniFindingKind, IniHit,
    IniReport, IniSection, MakeCensus, MakeFindingKind, MakeHit, MakeReport, MakeTarget,
    ValueShape, ZoneCensus, ZoneFindingKind, ZoneHit, ZoneRecord, ZoneReport, MAX_INI_KEYS,
    MAX_INI_SECTIONS, MAX_LEAP22_ENTRIES, MAX_LEAP22_EXAMINED, MAX_LEAP22_LISTED,
    MAX_LEAP22_PARSE_BYTES, MAX_LEAP22_SCAN_BYTES, MAX_LEAP22_SENSITIVITY_SCAN_BYTES,
    MAX_MAKE_TARGETS, MAX_MAKE_VARIABLES, MAX_ZONE_RECORDS,
};

pub use leap22_formats::{
    graphql_census_history, graphql_report_entry, graphql_report_text, graphql_summary_lines,
    prom_census_history, prom_report_entry, prom_report_text, prom_summary_lines,
    proto_census_history, proto_report_entry, proto_report_text, proto_summary_lines,
    GraphqlCensus, GraphqlFindingKind, GraphqlHit, GraphqlOperation, GraphqlReport, PromCensus,
    PromFindingKind, PromHit, PromMetric, PromReport, ProtoCensus, ProtoFindingKind, ProtoHit,
    ProtoReport, ProtoType, MAX_FORMAT_TOKENS, MAX_GRAPHQL_DEFINITIONS, MAX_GRAPHQL_DEPTH,
    MAX_PROM_METRICS, MAX_PROM_SAMPLES, MAX_PROTO_FIELDS, MAX_PROTO_TYPES,
};

pub use leap23::{
    k8s_census_history, k8s_report_entry, k8s_report_text, k8s_summary_lines, nginx_census_history,
    nginx_report_entry, nginx_report_text, nginx_summary_lines, openapi_census_history,
    openapi_report_entry, openapi_report_text, openapi_summary_lines, pgn_census_history,
    pgn_report_entry, pgn_report_text, pgn_summary_lines, subtitle_census_history,
    subtitle_report_entry, subtitle_report_text, subtitle_summary_lines, tf_census_history,
    tf_report_entry, tf_report_text, tf_summary_lines, K8sCensus, K8sContainer, K8sDocument,
    K8sFindingKind, K8sHit, K8sReport, NginxCensus, NginxFindingKind, NginxHit, NginxReport,
    NginxServer, NginxUpstream, OpenApiCensus, OpenApiFindingKind, OpenApiHit, OpenApiOperation,
    OpenApiReport, PgnCensus, PgnFindingKind, PgnGame, PgnHit, PgnReport, SubtitleCensus,
    SubtitleFindingKind, SubtitleHit, SubtitleReport, TfBlock, TfCensus, TfFindingKind, TfHit,
    TfReport, MAX_K8S_CONTAINERS, MAX_K8S_DOCUMENTS, MAX_LEAP23_ENTRIES, MAX_LEAP23_EXAMINED,
    MAX_LEAP23_LINES, MAX_LEAP23_LISTED, MAX_LEAP23_PARSE_BYTES, MAX_LEAP23_SCAN_BYTES,
    MAX_LEAP23_SENSITIVITY_SCAN_BYTES, MAX_LEAP23_TOKENS, MAX_NGINX_SERVERS,
    MAX_OPENAPI_OPERATIONS, MAX_PGN_GAMES, MAX_SUBTITLE_CUES, MAX_TF_BLOCKS,
};
