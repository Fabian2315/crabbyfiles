//! Crabby Calendar core: event model, recurrence expansion,
//! month/week/day/agenda view models, reminders, multiple coloured
//! calendars, search, ICS import/export, CalDAV protocol +
//! sync planner (`caldav`, transport supplied by host), local persistence
//! (`persist`: atomic, lossless store file), and a semantic agent
//! facade (`agent`: permissions, confirmation, audit).
//!
//! Pure std (no new dependencies); the binary (`main.rs`) renders
//! this with the Crabby UI engine (own platform/render/text/theme
//! crates, no frameworks, no webview).
//!
//! Timezone model is deliberately honest: UTC, fixed offsets, and
//! floating wall time are exact; common named IANA zones convert
//! with embedded DST rules ([`tz`]); a `VTIMEZONE` definition in
//! an imported document resolves its `TZID` from its own
//! observance rules ([`vtimezone`]); and named zones with neither
//! are preserved but labelled offset-unresolved (see
//! [`datetime::TimeZone`]). Reminder delivery state lives in
//! [`reminders`]; CalDAV sync-session bookkeeping in
//! [`sync_session`].
//!
//! Real-server proof is still owed and is not claimed here:
//! CalDAV is exercised against scripted transports and
//! fixtures, not a live server account, and scheduling mail
//! is handed to Crabby Mail for review/queueing (Calendar
//! itself sends nothing). Provider quirks remain unverified
//! until a real CalDAV account and a real SMTP acceptance
//! are run end to end.

pub mod agent;
pub mod alarm_ext;
pub use alarm_ext::{
    acknowledge_alarm, build_snooze_alarm, parse_extended_alarms, plan_alarm_delivery,
    write_extended_alarm, AlarmDecision, AlarmDeliveryPlan, AlarmExtError, AlarmExtResult,
    AlarmPlanEntry, AlarmRelation, ExtendedAlarm, LocationState, Proximity, MAX_ALARM_EXT_BYTES,
    MAX_ALARM_FIELD_BYTES, MAX_EXTENDED_ALARMS, MAX_SNOOZE_DEPTH,
};
pub mod availability;
pub use availability::{
    availability_events_from_store_assuming_utc, merge_time_spans, plan_availability,
    AvailabilityConfig, AvailabilityError, AvailabilityEvent, AvailabilityPlan, AvailabilityReport,
    AvailabilitySlot, AvailabilityStatus, DailyWindow, SlotRank, TimeSpan,
    MAX_AVAILABILITY_BUFFER_MINUTES, MAX_AVAILABILITY_CANDIDATES,
    MAX_AVAILABILITY_DURATION_MINUTES, MAX_AVAILABILITY_EVENTS, MAX_AVAILABILITY_HORIZON_DAYS,
    MAX_AVAILABILITY_SLOTS, MAX_DAILY_WINDOWS,
};
pub mod caldav;
pub mod calendar_meta;
pub mod dav_auth;
pub use calendar_meta::{
    normalize_color, normalize_source, parse_calendar_meta, parse_document_meta, plan_subscription,
    uri_host, write_calendar_meta, write_conference, CalendarImage, CalendarMeta, Conference,
    ConferenceFeature, ConferenceSafety, DocumentMeta, EventConferences, ImageDisplay, ImagePlan,
    MetaError, MetaResult, SubscriptionPlan, MAX_CONFERENCES_PER_EVENT, MAX_INLINE_IMAGE_BYTES,
    MAX_META_BYTES, MAX_REFRESH_SECS, MIN_REFRESH_SECS,
};
pub mod participant;
pub use participant::{
    normalize_address, parse_participants, plan_roster, write_participant, Participant,
    ParticipantError, ParticipantResult, ParticipantType, RosterEntry, RosterEntryKind, RosterPlan,
    MAX_PARTICIPANTS_PER_EVENT, MAX_PARTICIPANT_BYTES, MAX_PARTICIPANT_FIELD_BYTES,
};
pub mod caldav_schedule;
pub use caldav_schedule::{
    freebusy_post_request, freebusy_query_ics, itip_post_request, parse_schedule_discovery,
    parse_schedule_inbox, parse_schedule_response, run_freebusy_query, run_itip_delivery,
    run_schedule_discovery, run_schedule_inbox, schedule_discovery_request,
    schedule_inbox_query_request, ScheduleDiscovery, ScheduleInboxItem, ScheduleRecipientResult,
    ScheduleResponse, MAX_SCHEDULE_INBOX_ITEMS, MAX_SCHEDULE_RECIPIENTS,
};
pub mod caldav_sync;
pub mod conflict_planner;
pub use conflict_planner::{
    apply_resolution, audit_conflicts, day_loads, planner_events_from_store, suggest_resolutions,
    CalendarLoad, ConflictAudit, ConflictCluster, ConflictPlannerConfig, ConflictSeverity, DayLoad,
    OverlapPair, PlannerEvent, ResolutionKind, ResolutionSuggestion, MAX_ALTERNATIVES,
    MAX_PLANNER_EVENTS,
};
pub mod datetime;
pub mod demo;
pub mod exceptions;
pub mod graph;
pub mod i18n;
pub mod ics;
pub mod itip;
pub mod keychain;
pub use itip::{
    accept_counter, apply_itip, apply_proposal, build_add, build_cancel, build_cancel_document,
    build_counter, build_decline_counter, build_imip_body, build_invite_handoffs,
    build_proposal_reply, build_publish, build_refresh, build_refresh_request, build_reply_handoff,
    build_request, event_changes, extract_imip, extract_method, handoff_file_name, imip_subject,
    outcome_status_line, parse_itip, plan_itip, plan_reply_transport, reply_handoff_file_name,
    serialize_reply_handoff, ItipAction, ItipMessage, ItipMethod, ItipOutcome, ItipProposal,
    ProposalKind as ItipProposalKind, ReplyTransportPlan, ReplyTransportState,
    ITIP_HANDOFF_VERSION, MAX_ITIP_BYTES, MAX_ITIP_EVENTS,
};
pub mod journal;
pub mod leap30;
pub use leap30::{
    apply_occurrence_scope, duplicate_event, format_slot_for_zone, list_exceptions, parse_polls,
    parse_templates, plan_occurrence_scope, revert_exception, serialize_polls, serialize_templates,
    EditScope, EventTemplate, ExceptionRow, OccurrenceScopePlan, PollSlot, PollStatus, PollVote,
    SchedulingPoll, SlotTally, VoteChoice, MAX_POLLS, MAX_POLL_INVITEES, MAX_POLL_SLOTS,
    MAX_TEMPLATES,
};
pub mod leap31;
pub use leap31::{
    agenda_to_html, agenda_to_text, assess_travel, build_agenda, classify_event_location,
    contrast_ratio, generate_contact_date_events, html_escape, label_text_for, plan_out_of_office,
    Agenda, AgendaDay, AgendaItem, BirthdayPlan, CalendarSet, CalendarWorkingHours, Category,
    CategoryBook, ContactDate, ContactDateKind, EventLocationKind, OooPlan, TravelAssessment,
    TravelBuffer, TravelConflict, WorkingHoursBook, COLORBLIND_PALETTE, STANDARD_PALETTE,
};
pub mod leap32;
pub use leap32::{
    contact_dates_from_records, permission_preview, visible_title, year_heatmap, BookingPlan,
    BookingStatus, CalendarInvitee, HeatDay, InviteStatus, PermissionPreview, Resource,
    ResourceBook, ResourceBooking, ResourceConflict, ResourceKind, SharingBook, SharingPlan,
    YearHeatmap, MAX_BOOKINGS, MAX_INVITEES, MAX_RESOURCES,
};
pub mod leap33;
pub use leap33::{
    apply_planner_move, booking_candidates, create_invitee, dual_zone_time, next_invitee_role,
    plan_picker_booking, plan_planner_move, planner_days, reminder_escalations,
    search_events_filtered, AttachmentBook, BookingCandidate, DualZoneTime, EscalationBook,
    EscalationState, EventAttachment, EventFilter, Leap33State, PlannerMove, PlannerPlan,
    ReminderEscalation, SavedFilter, SavedFilterBook, ScanState, TravelLeg, TravelLegKind,
    TravelMode, INVITEE_ROLES, MAX_ATTACHMENTS_PER_EVENT, MAX_INLINE_ATTACHMENT_BYTES,
};
pub mod leap34;
pub use leap34::{
    book_focus_block, conflict_alternatives, focus_blocks, meeting_load, rsvp_tracker,
    series_health, AlternativeSlot, FreeBlock, LoadDay, MeetingLoad, RsvpRow, SeriesHealth,
    SeriesRow,
};
pub mod jscalendar;
pub use journal::{
    journal_between, journal_category_counts, journal_on, journal_streak_days, parse_journal,
    search_journal, sorted_journal, write_journal_ics, JournalEntry, JournalStatus,
};
pub use jscalendar::{
    event_from_jscalendar, event_to_jscalendar, export_jscalendar_group, format_duration,
    format_local_datetime, import_jscalendar, parse_duration, parse_local_datetime,
    parse_recurrence_rule, plan_event_patch, write_recurrence_rule, ImportReport, JVal, JsCalError,
    JsCalResult, MAX_JSCAL_BYTES, VTIMEZONE_VENDOR_PROP,
};
pub mod model;
pub mod oauth_vault;
pub mod persist;
pub mod presence;
pub use presence::{
    audit_focus, countdown_label, day_brief, focus_blocks_between, next_focus_block, next_up,
    ooo_conflicts, parse_presence, plan_invite_during_ooo, serialize_presence, DayBrief,
    FocusAudit, FocusBlock, FocusIntrusion, FocusWindow, InviteDecision, InvitePlan,
    LocationCounts, LocationSchedule, OooDeclinePolicy, OutOfOffice, PresenceProfile,
    WorkingLocation, MAX_FOCUS_WINDOWS, MAX_LOCATION_OVERRIDES, MAX_OOO_BLOCKS,
};
pub mod presence_publish;
pub use presence_publish::{
    export_presence_payload, plan_presence_publish, PresencePublishPlan, PresencePublishPolicy,
    MAX_PUBLISH_AUDIENCE_CHARS, MAX_PUBLISH_HORIZON_DAYS,
};
pub mod reminders;
pub mod scheduling;
pub use scheduling::{
    availability_from_freebusy, availability_from_store_assuming_utc, explain_slot,
    find_meeting_slots, merge_busy_periods, parse_freebusy, write_freebusy_document,
    zone_supports_scheduling, AttendeeAvailability, AttendeeState, AttendeeVerdict, BusyPeriod,
    FbType, FreeBusyDocument, HoldBook, HoldStatus, SchedulingAssistantModel, SchedulingRequest,
    SchedulingRow, SlotCandidate, TentativeHold, MAX_ATTENDEES, MAX_BUSY_PERIODS_PER_ATTENDEE,
    MAX_CANDIDATES_EVALUATED, MAX_FREEBUSY_BYTES, MAX_FREEBUSY_COMPONENTS, MAX_FREEBUSY_PERIODS,
    MAX_HOLDS, MAX_SCHEDULING_WINDOW_DAYS, MAX_SLOTS_RETURNED,
};
pub mod series_split;
pub use series_split::{
    plan_series_split, split_series, SeriesSplit, SeriesSplitPlan, SplitError, SplitResult,
    MAX_SPLIT_COUNTED_OCCURRENCES, MAX_SPLIT_ID_BYTES, MAX_SPLIT_MIGRATED,
};
pub mod sharing;
pub use sharing::{
    apply_rsvp, attendees_of, build_rsvp_reply, find_conflicts, parse_attendee_line, redact_event,
    rsvp_tally, store_attendee_states, write_freebusy, Attendee, AttendeeRole, Conflict, CutType,
    PartStat, RsvpTally, ShareGrant, ShareList, SharePermission,
};
pub mod sync_session;
pub mod tasks;
pub use tasks::{
    busy_minutes_in_working_hours, find_free_slots, overdue_tasks, parse_tasks, plan_task_sync,
    ready_tasks, sorted_tasks, task_blocked_by, task_content_hash, task_dependency_cycles,
    task_resource_href, tasks_due_between, tasks_due_on, write_tasks_ics, FreeSlot,
    RemoteTaskResource, Task, TaskRelType, TaskRelation, TaskStatus, TaskSyncAction, WorkingHours,
    MAX_TASK_RECURRENCE_DATES, MAX_TASK_RELATIONS,
};
pub mod transition_planner;
pub use transition_planner::{
    classify_location, normalize_location, plan_transitions, transition_events_from_store,
    validate_transition_config, BufferBlock, BufferKind, ClassifiedLocation, LegSeverity,
    LocationKind, ProposalKind, TransitionConfig, TransitionDiagnostic, TransitionEvent,
    TransitionLeg, TransitionPlan, TransitionProposal, TransitionReport, TransitionSeverity,
    TravelOverride, TravelSource, MAX_LOCATION_CHARS, MAX_PREP_MINUTES, MAX_TRANSITION_EVENTS,
    MAX_TRANSITION_GAP_MINUTES, MAX_TRAVEL_MINUTES, MAX_TRAVEL_MODE_CHARS, MAX_TRAVEL_OVERRIDES,
};
pub mod editor_conflicts;
pub use editor_conflicts::{
    assess_proposed, ConflictAssessment, ConflictHit, ProposedEvent, SlotSuggestion,
    MAX_CONFLICT_SUGGESTIONS,
};
pub mod import_preview;
pub use import_preview::{
    apply_import, classify_import, ImportApplyReport, ImportChoice, ImportClass, ImportPreview,
    ImportPreviewItem, MAX_IMPORT_PREVIEW_ITEMS,
};
pub mod tz;
pub mod tz_generate;
pub use tz_generate::{
    generatable_zone_ids, generate_vtimezone, local_to_utc, utc_to_local, zone_label_at,
    zone_offset_at_utc, REQUIRED_ZONES,
};
pub mod vavailability;
pub use vavailability::{
    combined_free_spans, parse_vavailability, write_vavailability_ics, AvailabilityDoc,
    AvailablePeriod, BusyType, MAX_AVAILABILITY_DOCS, MAX_AVAILABLE_PERIODS,
};
pub mod vtimezone;
pub mod webcal;
pub use crabby_suite_ui::png;
pub use webcal::{
    feed_refresh_hint, normalize_feed_url, parse_feed_url, refresh_subscription,
    remove_subscription, FeedOutcome, FeedUrl, HttpsFeedTransport, WebCalSubscription,
    MAX_WEBCAL_BYTES, MAX_WEBCAL_SUBSCRIPTIONS,
};
pub mod views;

pub use agent::{
    ActionInfo as AgentActionInfo, AgentApi, AgentPermissions, AuditEntry as AgentAuditEntry,
    AvailabilitySummary, EventSummary, FreeBusySummary, Invitation, JournalSummary,
    TaskDependencySummary, TaskOccurrenceSummary,
};
pub use caldav::{
    calendar_component_query_request, calendar_list_request, calendar_multiget_request,
    calendar_props_request, calendar_query_request, calendar_sync_token_request, classify_status,
    parse_multistatus, plan_sync, sync_collection_request, CalDavRequest, LocalState, MultiStatus,
    RemoteResource, ResponseClass, ServerUrl, SyncAction,
};
pub use caldav_sync::{
    event_content_hash, events_content_hash, journal_sync_hash, parse_http_response,
    sync_once as caldav_sync_once, sync_once_with_components as caldav_sync_once_with_components,
    sync_once_with_credential as caldav_sync_once_with_credential, task_sync_hash, CalDavResponse,
    CalDavTransport, ComponentEntry, ComponentLists, ComponentSyncState, HttpsTransport,
    SyncReport as CalDavSyncReport,
};
pub use datetime::{
    Date, DateTime, GapPolicy, OverlapPolicy, TimeOfDay, TimeZone, TzKind, Weekday,
};
pub use dav_auth::{AuthMode as DavAuthMode, DavCredential};
pub use exceptions::{
    cancel_occurrence, detach_occurrence, excluded_occurrences, recurrence_summary,
    restore_occurrence, DetachedOccurrence, ExceptionError, OccurrenceEdit, RecurrenceSummary,
};
pub use graph::{
    create_event as graph_create_event, delete_event as graph_delete_event,
    fetch_calendar_delta as graph_fetch_calendar_delta,
    fetch_calendar_view as graph_fetch_calendar_view, graph_error, is_delta_expired_response,
    list_calendars as graph_list_calendars, local_event_to_graph_json, merge_graph_fetch,
    merge_graph_fetch_full, replay_graph_writes, update_event as graph_update_event, GraphCalendar,
    GraphDeltaFetch, GraphDeltaState, GraphEnqueueOutcome, GraphFetch, GraphMergeReport,
    GraphPendingWrite, GraphReplayReport, GraphResponse, GraphTransport, GraphWriteError,
    GraphWriteQueue, HttpsGraphTransport, GRAPH_BASE, GRAPH_CALENDAR_SCOPE,
    MAX_GRAPH_PENDING_WRITES,
};
pub use i18n::{leap30_str, leap31_str, leap32_str, leap33_str, leap34_str, LocaleNames};
pub use ics::{
    merge_import, parse_ics, parse_vtimezone, write_ics, write_invitation_ics, write_vtimezone,
    IcsError, IcsImport, MergeReport, MAX_ICS_BYTES, MAX_ICS_EVENTS,
};
pub use keychain::{
    KeychainError as CalendarKeychainError, MemorySecretStore as CalendarMemorySecretStore,
    SecretStore as CalendarSecretStore, SystemSecretStore as CalendarSystemSecretStore,
};
pub use model::{
    format_interval_seconds, Calendar, CalendarStore, Event, EventStatus, Frequency, Occurrence,
    RecurrenceRule, Reminder, ReminderAction, ReminderDue, ReminderRepeat, ReminderTrigger,
    WeekdayRule, MAX_OCCURRENCES_PER_EVENT_QUERY, MAX_REMINDER_LEAD_MINUTES, MAX_REMINDER_REPEATS,
    MAX_REMINDER_REPEAT_INTERVAL_SECONDS,
};
pub use oauth_vault::{
    client_id_from_env as calendar_oauth_client_id_from_env,
    provider_for_account as calendar_oauth_provider_for_account, shared_refresh_key,
    CalendarOAuthProvider, CalendarOAuthVault, CalendarSurface,
    HttpsTokenEndpoint as CalendarHttpsTokenEndpoint, RefreshSource,
    REFRESH_TOKEN_ENV as CALENDAR_OAUTH_REFRESH_TOKEN_ENV,
    SHARED_KEYCHAIN_SERVICE as OAUTH_SHARED_KEYCHAIN_SERVICE,
};
pub use persist::{
    app_data_dir, default_store_path, deserialize_store, deserialize_store_with_meta, load_store,
    load_store_with_meta, resolve_app_data_dir, save_store, save_store_with_meta, serialize_store,
    serialize_store_with_meta, CalDavMeta, StoreError, StoreMeta,
};
pub use png::encode_png_argb;
pub use reminders::{ReminderEngine, ReminderKey, ReminderState, SnoozePreset};
pub use sync_session::{ConflictChoice, SyncOutcome, SyncSession};
pub use tz::{known_zone_ids, WallResolution, ZoneOffset};
pub use views::{
    agenda_view, day_view, month_view, plan_drag, snap_drag_minutes, week_view, year_view,
    DragMode, DragPlan, ViewKind, YearView, DRAG_SNAP_MINUTES,
};
pub use vtimezone::{
    format_utc_offset, parse_utc_offset, Observance, ObservanceKind, VTimeZone, VtzOffset,
    VtzTransition, VtzWallResolution,
};
