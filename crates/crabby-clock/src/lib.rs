//! Crabby Clock core: civil time conversion, DST rule engine
//! for world-clock cities, stopwatch with laps, countdown
//! timers, focus (pomodoro) cycles, repeating alarms with
//! snooze, alarm/timer/focus persistence, and a semantic
//! agent API with permissions and audit.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! is a tabbed clock window on the shared Crabby UI engine.
//!
//! Leap-2 adds schedule planning: multi-occurrence alarm
//! previews, timer finish projection across repeat cycles,
//! a back-to-back focus plan, DST transition lists, and
//! civil dawn/dusk plus solar noon in the daylight summary.
//!
//! Leap-3 adds insight and interchange: stopwatch lap
//! insights (median/p90/consistency/trend, rankings,
//! projected finish range), a snooze-escalation policy,
//! alarm collision detection, named interval programs,
//! daily focus-goal progress, iCalendar alarm export, a
//! multi-day meeting-overlap finder, an hour-by-hour
//! conversion table, and offset-difference labels — all
//! read-gated through the agent facade.
//!
//! Leap-5 adds analytics: a scored cross-timezone meeting
//! planner with pain/fairness rotation, adherence streaks,
//! Julian/ordinal/ISO-week calendar computation, moon-phase
//! and season-event approximations, business-duration
//! arithmetic, age/countdown breakdowns, and session-history
//! statistics — read-gated through the agent facade where
//! they apply.
//!
//! Leap-4 adds planning: calendar recurrence (daily/weekly/
//! monthly/yearly with month-end policies) and business-day
//! arithmetic, natural-language "when" parsing, sleep-cycle
//! options and sleep summaries, daylight-year and DST-year
//! analytics, alarm DST gap/fold impact, a multi-timer finish
//! timeline, and stopwatch pace plans — read-gated through
//! the agent facade where they apply.
//!
//! Leap-6 adds calendar and speech depth: Easter computus
//! (Western and Orthodox) with movable feasts, fiscal and
//! 4-4-5 retail calendars, an RFC 5545 RRULE subset with
//! EXDATE exclusions, interval algebra with slot finding,
//! clock drift/skew estimation, twilight bands, solar
//! position and depression-angle times, spoken-time
//! phrasing with an accessibility announcement queue, and
//! countdown/anniversary milestones — read-gated through
//! the agent facade where they apply.
//!
//! Leap-7 adds `leap7`: sidereal time and the equation of
//! time, RFC 3339/2822 and ISO-duration interchange, cron
//! expressions with next-fire search, jet-lag/circadian
//! planning and roster expansion, TAI/GPS/NTP and other
//! alternative time scales, and harmonic tide prediction.
//!
//! Leap-9 adds `leap9`: TZif timezone-database parsing and
//! POSIX TZ rules, iCalendar import with busy/free analysis,
//! schedule optimisation (weighted intervals, Moore-Hodgson,
//! WSPT, preemptive EDF, focus packing, CPM), and habit
//! strength / focus analytics.
//!
//! Leap-10 adds `leap10`: prayer/astronomical times with
//! named calculation methods, high-latitude rules and qibla
//! bearing, a time-zone abbreviation catalogue with explicit
//! ambiguity plus an offset-history model with curated sample
//! zones, shift-roster fatigue rules and fairness, deep
//! stopwatch lap analytics (regression projection, segments,
//! outliers), and countdown/event planning with checkpoints
//! and task readiness.
//!
//! Leap-8 adds `leap8`: world-calendar conversion (Julian,
//! Coptic, Ethiopic, tabular Islamic, Hebrew, arithmetic
//! Jalali, Maya Long Count, sexagenary years), computing-
//! epoch interchange (FILETIME, .NET ticks, WebKit, Cocoa,
//! Excel/OLE serials, classic Mac), a quiet-hours alarm
//! policy, analog hand geometry and SMPTE timecode, and
//! ISO 8601 interval / repeating-interval expansion.
//!
//! Leap-11 adds `leap11`: historical chronology (cutovers,
//! Old Style/New Style, dual dating, computus elements, era
//! years, Roman dates), recurring meeting-time fairness
//! rotation, calendar conflict-resolution planning,
//! focus-protocol day planning, accessibility announcements
//! (verbosity, chimes, Braille, haptics, Morse), and
//! temporal/planetary hours with a mean moon calendar.
//!
//! Leap-12 adds `leap12`: full RFC 5545 recurrence depth
//! (sub-daily frequencies, BYHOUR/BYMINUTE/BYSECOND,
//! BYYEARDAY, BYWEEKNO, recurrence-set algebra, plain-
//! English descriptions), scheduling optimisation
//! (Hungarian assignment, knapsack, bin packing, interval
//! colouring, deadline sequencing), Keplerian planetary
//! positions with eclipse-possibility estimation,
//! multi-zone DST planning (merged calendars, meeting
//! drift, date-line spread, itineraries), and focus/habit
//! time-series analytics (Holt forecast, change points,
//! autocorrelation, Markov transitions, streak survival).
//!
//! Leap-13 adds `leap13`: clock-synchronisation algorithms
//! (NTP offset/delay, clock filter, Marzullo intersection,
//! Allan deviation, Kalman steering), discrete-event alarm
//! simulation (speaker contention, doze deferral, snooze
//! Monte-Carlo, periodic-task feasibility), equatorial
//! astronomy (alt-az, rise/set/transit, precession,
//! galactic/ecliptic conversion, bright-star visibility),
//! further calendars (French Republican, Discordian, Saka,
//! revised Bengali, era years, Mars sol date), and a
//! holiday rule engine (observed shifts, US-federal and
//! England sample sets, bridge days, long weekends).
//!
//! Leap-14 adds `leap14`: TZif writing (v2/3/4) with
//! validation, POSIX TZ formatting and evaluator depth
//! (next transition, offset segments, gap/fold local
//! resolution), the leap-second table as data (NTP
//! leap-seconds file parse/write, linear smear, 23:59:60
//! labelling), ISO week dates, Julian/Gregorian cutover
//! presets, proleptic Julian and Revised Julian
//! conversion, Hebrew molad/Rosh Hashanah arithmetic,
//! tabular Islamic variants, truncated-series Moon state
//! with quarter refinement, Saros/inex/tritos projection,
//! planetary synodic/retrograde/conjunction search,
//! cron-under-DST policies, business-calendar models with
//! date-adjustment and day-count conventions, and
//! time-series resampling/gap-filling/LTTB/as-of alignment.
//!
//! Leap-15 adds `leap15`: IEEE 1588 PTP discipline
//! (end-to-end/peer-delay measurement, BMCA dataset
//! comparison, PI servo simulation, holdover projection),
//! timing metrology (MTIE, TDEV, phase-noise jitter,
//! wander-mask compliance), satellite TLE parsing with
//! Kepler propagation, look angles and pass prediction,
//! systemd `OnCalendar` expressions, Bahá'í/Armenian/
//! Egyptian/Fasli/Nanakshahi calendars with era years, and
//! Go/systemd/verbose duration parsing with five formatting
//! styles and CLDR-plural relative-time phrasing.
//!
//! Leap-16 adds `leap16`: NTP/SNTP wire packets (RFC 5905
//! encode/decode, extension fields, Kiss-o'-Death and
//! reference-id decoding, timestamp era resolution), NMEA
//! 0183 GNSS sentences (GGA/RMC/ZDA/GSA/GSV/GLL/VTG,
//! GPS week rollover), Quartz-style cron (`?`, `L`, `nW`,
//! `x#n`, optional year), Hindu panchanga elements
//! (tithi/nakshatra/yoga/karana/vara), major meteor
//! showers (peak solar longitude, radiant, rate estimate),
//! and timing-policy algorithms (token bucket, GCRA,
//! fixed/sliding windows, jittered backoff, circuit
//! breaker).
//!
//! Leap-18 adds `leap18`: horology (pendulum circular
//! error, thermal/gravity rate terms, balance amplitude,
//! gear-train ratios and approximation, chronometer rate
//! fitting), Aztec Tonalpohualli/Xiuhpohualli calendars
//! with the Calendar Round and the Pawukon/weton 210-day
//! cycle (Galungan/Kuningan/Saraswati/Pagerwesi), exoplanet
//! transit ephemeris fitting (linear/quadratic, O-C,
//! duration/depth geometry), Lomb-Scargle/PDM spectral
//! analysis of uneven samples, and flow-shop scheduling
//! (Johnson, NEH, CDS) with PERT project analysis.
//!
//! Leap-20 adds `leap20`: relativistic time (Lorentz
//! factor, twin paradox, 1g rocket flight, Schwarzschild
//! dilation/redshift, GPS rate budget, flown-clock
//! estimates), geochronology (Bateman decay chains,
//! isochron dating with MSWD, K-Ar/Ar-Ar, U-Pb concordia
//! and discordia), the geologic time scale with polarity
//! chrons, orbital-mechanics time (Kepler/Barker/hyperbolic
//! anomalies, Hohmann transfers, synodic phase waits),
//! Milankovitch Berger insolation, phenology degree-days
//! and climate indices, and Julian Period chronology with
//! Assyrian/Amazigh/Kurdish eras and Doomsday weekdays.
//!
//! Leap-21 adds `leap21`: pulsar and variable-star timing
//! (spin-down age/field/luminosity, braking index, glitch
//! recovery, binary Roemer/Shapiro/Einstein delays, Cepheid
//! and RR Lyrae distances), Lambda-CDM cosmological time
//! (age, lookback, comoving/luminosity/angular distances,
//! horizons, redshift drift), queueing waiting times
//! (M/M/1, M/M/c Erlang B/C, Pollaczek-Khinchine, Kingman,
//! finite capacity, priorities, staffing), reliability
//! lifetimes (Weibull hazard/quantiles, FIT/availability,
//! k-out-of-n, bathtub hazard, age replacement, spares),
//! embedded/media clock timing (UART/I2C/SPI/CAN, LoRa
//! airtime and duty cycle, PWM/servo, audio sample-clock
//! drift, video pacing/pulldown, 5G NR slots), and traffic-
//! signal timing (Webster cycle/greens, HCM delay/LOS,
//! yellow/all-red/pedestrian intervals, dilemma zone,
//! gap-acceptance capacity).
//!
//! Leap-22 adds `leap22` and `leap22b`: pharmacokinetic
//! timing (compartment curves, accumulation, infusion and
//! oral absorption, loading/maintenance doses), thermal-
//! process timing (Newton heating/cooling, lumped
//! capacitance, D/z lethality with F0 and pasteurisation
//! integrals, Arrhenius/Q10 and mean kinetic temperature),
//! battery charge/discharge timing (Peukert capacity,
//! CC-CV taper, Coulomb counting, cycle fade, packs),
//! acoustic timing (sound speed and alignment delays, SPL
//! sums/Leq, Sabine/Eyring/Millington-Sette reverberation,
//! room modes, A-weighting, Haas zones), radar/lidar/FMCW/
//! sonar ranging (resolution, unambiguous range/velocity,
//! Doppler, range equation, Mackenzie/Thorp, sonar
//! margins), and control step-response timing (first- and
//! second-order metrics and exact step, margins,
//! Ziegler-Nichols, sampling/aliasing, Bode). The suggested
//! cron/business-day/computus/planet/eclipse/TZif/NTP/
//! stopwatch/ISO-week/sunrise areas were already covered by
//! earlier leaps and are not repeated.
//!
//!
//! Leap-23 adds `leap23`: fluid/hydraulic timing (Reynolds
//! number and regime, pipe transit/residence, Torricelli
//! draining, Darcy-Weisbach/Hagen-Poiseuille loss with
//! Haaland/Swamee-Jain/Colebrook friction, Manning/Chezy
//! channels, weirs, water-hammer/Joukowsky surge), diffusion
//! and separation timing (Fick/Einstein diffusion,
//! Stokes-Einstein, membrane lag/osmosis, Stokes settling,
//! centrifuge RCF/Svedberg pelleting, chromatography plates/
//! resolution/van Deemter), chemical and enzyme kinetics
//! (integrated reaction orders, consecutive/reversible/
//! parallel reactions, Eyring rates, Michaelis-Menten both
//! ways, inhibition, Hill, van't Hoff), population and
//! epidemic dynamics (logistic/Gompertz, Lotka-Volterra,
//! SIR/SEIR integration with final size and herd threshold,
//! branching extinction, drift/selection/coalescent),
//! astrophysical timescales (GW chirp inspiral, ISCO,
//! Hawking evaporation, Eddington/Salpeter, free-fall/Jeans/
//! Kelvin-Helmholtz, Bondi, Roche/Hill, synchrotron cooling,
//! plasma/Alfven scales), and geophysical wave timing
//! (seismic S-P distance and moduli, Gutenberg-Richter/Omori,
//! tsunami and ocean-wave dispersion, seiche, Coriolis/
//! inertial/Foucault, Rossby/Ekman, consolidation and
//! groundwater travel, Brunt-Vaisala).
//!
//! Honest limits: DST is a current-rules engine, not a full
//! timezone database (see `dst`), alarms ring only while the
//! app runs, a focus phase that ends while the app is closed
//! completes only that one phase (no cascading breaks), and
//! the agent API is a library facade, not a network endpoint.

pub mod agent;
pub mod analytics;
pub mod dst;
pub mod leap10;
pub mod leap11;
pub mod leap12;
pub mod leap13;
pub mod leap14;
pub mod leap15;
pub mod leap16;
pub mod leap17;
pub mod leap18;
pub mod leap19;
pub mod leap20;
pub mod leap21;
pub mod leap22;
pub mod leap22b;
pub mod leap23;
pub mod leap6;
pub mod leap7;
pub mod leap8;
pub mod leap9;
pub mod model;
pub mod persist;
pub mod planner;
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
pub mod solar;
pub mod strings;
pub use crabby_suite_ui::png;
pub mod time;

pub use agent::{ActionInfo, AgentApi, AgentPermissions, AuditEntry, CityDetail, HealthInfo};
pub use analytics::{
    add_business_minutes, breakdown_between, business_seconds_between, countdown_between,
    date_from_iso_week, date_from_julian_day_number, date_from_ordinal, decompose_duration_secs,
    fairest_slot, humanize_duration_secs, julian_day_number, julian_day_number_checked,
    meeting_pain, modified_julian_date, moon_phase, ordinal_date, pain_totals, plan_meetings,
    rolling_met_rate, season_event_unix, season_events, summarize_adherence, summarize_sessions,
    sun_longitude_deg, AdherenceSummary, DateBreakdown, DayLog, DurationParts, KindStats,
    MeetingSlot, MoonPhase, Participant, ParticipantLocal, SeasonEvent, SessionKind, SessionRecord,
    SessionSummary, WorkSchedule,
};
pub use dst::{
    business_overlap, cities_by_offset, conversion_table, effective_offset,
    effective_offset_checked, is_dst, is_dst_checked, minutes_until_transition,
    next_business_overlap, next_transition, next_transitions, offset_difference_label,
    offset_difference_min, offset_difference_min_checked, resolve_local, resolve_local_checked,
    rule_for_city, transitions_between, transitions_between_checked, ConversionRow, DstRule,
    LocalResolution,
};
pub use leap6::{
    countdown_announcements, countdown_progress, covered_secs, days_until_month_day, earliest_slot,
    elapsed_milestones, estimate_drift, expand_rrule, format_rrule, interval_gaps, light_band,
    longest_gap, median_offset_ms, merge_intervals, movable_feast, movable_feasts,
    next_anniversary, next_leap_day, next_rrule_occurrence, next_western_easter,
    nth_weekday_of_year, number_words, orthodox_easter, parse_rrule, retail_445_period,
    retail_445_position, retail_445_weeks, retail_445_year_start, sanitize_announcement,
    shadow_factor_time_at, solar_position_at, spoken_duration_secs, spoken_relative_secs,
    spoken_time, subtract_intervals, sun_depression_times, sun_depression_times_at, twilight_bands,
    twilight_bands_at, western_easter, Announcement, AnnouncementPriority, AnnouncementQueue,
    ByDay, DriftEstimate, DriftSample, FiscalCalendar, FiscalPosition, FiscalYearLabel, LightBand,
    Milestone, MovableFeast, Retail445Position, Rrule, RruleFreq, SolarPosition, TimeInterval,
    Twilight, TwilightBands, MAX_ANNOUNCEMENTS, MAX_ANNOUNCEMENT_CHARS, MAX_DRIFT_SAMPLES,
    MAX_INTERVALS, MAX_MILESTONES, MAX_RRULE_CHARS, MAX_RRULE_EXDATES, MAX_RRULE_OCCURRENCES,
};
pub use model::{
    alarm_collisions, alarm_ics, alarms_ics, alarms_ics_tz, day_part, fold_search_text,
    missed_alarms, parse_duration, pinned_first, relative_day_label, search_cities,
    upcoming_alarms, Alarm, AlarmCollision, CountdownTimer, DayPart, FocusGoalProgress, FocusPhase,
    FocusPlanEntry, FocusSession, IntervalProgram, IntervalSegment, Lap, LapInsights, SnoozePolicy,
    Stopwatch, TimerState, WorldCity, MAX_INTERVAL_SEGMENTS, MAX_PLAN_ENTRIES, TIMER_PRESETS,
    WORLD_CITIES,
};
pub use persist::{
    backup_path, checked_serialize_alarms, checked_serialize_store_full, deserialize_alarms,
    deserialize_alarms_at, deserialize_store, deserialize_store_at, load_alarms, load_alarms_at,
    load_store, load_store_at, save_alarms, save_store, save_store_full, serialize_alarms,
    serialize_store, serialize_store_full, ClockPrefs, Store, MAX_STORE_BYTES,
};
pub use planner::{
    add_business_days, alarm_dst_days, alarm_dst_impacts, alarm_dst_impacts_checked,
    bedtime_for_alarm, bedtimes_for_wake, business_days_between, daylight_change, daylight_year,
    dst_year_summary, is_business_day, next_business_day, nth_weekday_of_month, offset_timeline,
    offset_timeline_checked, pace_plan, pace_plan_with_strategy, parse_clock_time,
    parse_time_expression, summarize_sleep, timer_finish_timeline, wake_times_for_bedtime,
    AlarmDstDay, AlarmDstKind, CivilDate, DaylightChange, DaylightYear, DstYearSummary,
    MonthEndPolicy, OffsetSegment, PacePlan, PaceSplit, PaceStrategy, ParsedWhen, ParsedWhenKind,
    Recurrence, SleepOption, SleepSummary, TimerFinish, MAX_PACE_LAPS, MAX_RECURRENCE_OCCURRENCES,
    MAX_TIMER_TIMELINE_ENTRIES,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use solar::{
    daylight_summary, daylight_summary_at, format_sun_minute, sun_times, sun_times_at,
    DaylightSummary, SunTimes,
};
pub use strings::{Locale, Strings};
pub use time::{
    civil_from_unix, discover_offset_min, format_date_long, format_duration_ms, format_offset,
    format_relative_secs, format_remaining, format_time, parse_hhmm, unix_from_civil, Civil,
    OffsetSource,
};

/// Unix seconds for a system time, flooring toward negative
/// infinity so pre-1970 instants (a badly set RTC) report
/// their real negative value instead of a false-ready 0.
fn unix_secs_of(t: std::time::SystemTime) -> i64 {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs().min(i64::MAX as u64) as i64,
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs().min(i64::MAX as u64) as i64;
            if d.subsec_nanos() > 0 {
                secs.saturating_add(1).saturating_neg()
            } else {
                secs.saturating_neg()
            }
        }
    }
}

/// Unix milliseconds for a system time, same flooring.
fn unix_ms_of(t: std::time::SystemTime) -> i64 {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis().min(i64::MAX as u128) as i64,
        Err(e) => {
            let d = e.duration();
            let ms = d.as_millis().min(i64::MAX as u128) as i64;
            if d.subsec_nanos() % 1_000_000 > 0 {
                ms.saturating_add(1).saturating_neg()
            } else {
                ms.saturating_neg()
            }
        }
    }
}

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    unix_secs_of(std::time::SystemTime::now())
}

/// Wall-clock Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    unix_ms_of(std::time::SystemTime::now())
}

#[cfg(test)]
mod now_tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn pre_epoch_instants_floor_negative_not_zero() {
        assert_eq!(unix_secs_of(UNIX_EPOCH), 0);
        assert_eq!(
            unix_secs_of(UNIX_EPOCH + Duration::new(90, 500_000_000)),
            90
        );
        assert_eq!(unix_secs_of(UNIX_EPOCH - Duration::new(90, 0)), -90);
        // 89.5 s before the epoch floors to -90, not -89 or 0.
        assert_eq!(
            unix_secs_of(UNIX_EPOCH - Duration::new(89, 500_000_000)),
            -90
        );
        assert_eq!(
            unix_ms_of(UNIX_EPOCH - Duration::new(2, 500_000_000)),
            -2_500
        );
        assert_eq!(unix_ms_of(UNIX_EPOCH - Duration::new(0, 1_500_200)), -2);
        assert_eq!(
            unix_ms_of(UNIX_EPOCH + Duration::new(1, 500_000_000)),
            1_500
        );
    }
}

pub use leap7::{
    analemma_point, apparent_solar_minutes, binary_clock_columns, binary_day_fraction,
    chronotype_from_mid_sleep, cron_next_after, decimal_time, decimal_to_standard,
    equation_of_time_at, equation_of_time_min, expand_roster, folded_offset_shift_min,
    format_iso_duration, format_ordinal_date, format_rfc2822, format_rfc3339, format_week_date,
    fuzzy_time, gmst_deg, gmst_hms, gps_minus_utc_secs, gps_to_unix, gps_week_broadcast,
    hexadecimal_time, jetlag_plan, julian_date, lmst_deg, mid_sleep_min, min_rest_between_shifts,
    ntp_to_unix, parse_cron, parse_iso_duration, parse_rfc2822, parse_rfc3339, roster_work_minutes,
    sleep_debt_min, social_jetlag_min, solar_declination_deg, spring_neap_period_days,
    swatch_beat_start_unix, swatch_beats, tai_minus_utc_secs, tai_to_unix, tide_constituent_period,
    tide_extrema, tide_height, tide_range, unix_to_gps, unix_to_ntp, unix_to_tai, Chronotype,
    CronExpr, IsoDuration, JetlagDay, JetlagPlan, Rfc3339, RosterDay, TideConstituent, TideExtreme,
    TideKind, TravelDirection, GPS_EPOCH_UNIX, MAX_CRON_OCCURRENCES, MAX_CRON_SEARCH_MINUTES,
    MAX_JETLAG_DAYS, MAX_ROSTER_DAYS, MAX_TIDE_CONSTITUENTS, MAX_TIDE_EXTREMA, MAX_TIMESTAMP_CHARS,
    SIDEREAL_DAY_SECS, SIDEREAL_YEAR_DAYS, TAI_MINUS_GPS_SECS, TIDE_CONSTITUENT_PERIODS,
    TROPICAL_YEAR_DAYS,
};

pub use leap8::{
    angle_between_hands_deg, apply_quiet_policy, cocoa_to_unix, convert_calendar,
    dotnet_ticks_to_unix, epoch_readings, evaluate_quiet, excel_1900_serial_to_unix,
    excel_1904_serial_to_unix, expand_repeating_interval, filetime_to_unix, format_iso_interval,
    frames_duration_secs, frames_to_timecode, gregorian_from_mayan, hand_angles_deg,
    mac_classic_to_unix, mayan_from_gregorian, mirror_time, next_allowed_instant,
    next_hand_event_secs, next_sexagenary_year, ole_date_to_unix, parse_iso_interval,
    parse_repeating_interval, parse_timecode, quiet_overlap_minutes, sexagenary_year,
    snooze_through_quiet, summarize_quiet, swapped_hands_valid, timecode_add_frames,
    timecode_to_frames, unix_micros_to_secs, unix_millis_to_secs, unix_nanos_to_secs,
    unix_secs_to_micros, unix_secs_to_millis, unix_secs_to_nanos, unix_to_cocoa,
    unix_to_dotnet_ticks, unix_to_excel_1900_serial, unix_to_excel_1904_serial, unix_to_filetime,
    unix_to_mac_classic, unix_to_ole_date, unix_to_webkit_micros, webkit_micros_to_unix,
    weekday_at, world_calendar, CalendarDate, CalendarKind, EpochReadings, FrameRate, HandEvent,
    IsoInterval, MayanDate, QuietDecision, QuietOutcome, QuietPolicy, QuietSummary, QuietWindow,
    RepeatingInterval, SexagenaryYear, Timecode, WorldCalendar, COCOA_EPOCH_UNIX,
    EXCEL_1900_EPOCH_UNIX, FILETIME_EPOCH_UNIX, MAC_EPOCH_UNIX, MAX_ISO_INTERVAL_CHARS,
    MAX_QUIET_BATCH, MAX_REPEATING_INTERVALS, MAX_TIMECODE_CHARS, OLE_EPOCH_UNIX,
};

pub use leap9::{
    critical_path, edf_schedule, focus_analytics, habit_days_to_target, habit_lapse_report,
    habit_strength, habit_strength_series, habit_weekday_profile, ics_busy_intervals,
    ics_busy_secs, ics_escape_text, ics_event_occurrences, ics_fold_line, ics_free_slots,
    ics_unescape_text, moore_hodgson, pack_focus_blocks, parse_ics, parse_posix_tz, parse_tzif,
    posix_dst_days_in_year, posix_offset_at, posix_transitions_for_year, recommend_focus_cycle,
    resolve_local_tzif, smith_rule_order, weighted_completion_sum, weighted_interval_scheduling,
    CpmEntry, DagTask, EdfOutcome, FocusAnalytics, FocusBlock, FocusCycleAdvice, FocusPacking,
    FocusSample, HabitDay, IcsCalendar, IcsEvent, LapseReport, LocalTimeResolution, OnTimePlan,
    PosixDst, PosixRule, PosixRuleDay, PosixTz, SchedJob, TzTransition, TzType, TzifZone,
    WeekdayHabit, WeightedInterval, WeightedSchedule, MAX_FOCUS_SAMPLES, MAX_HABIT_DAYS,
    MAX_ICS_CHARS, MAX_ICS_EVENTS, MAX_ICS_LINE_CHARS, MAX_POSIX_TZ_CHARS, MAX_SCHEDULE_JOBS,
    MAX_TZIF_BYTES, MAX_TZIF_LEAPS, MAX_TZIF_TRANSITIONS, MAX_TZIF_TYPES,
};

pub use leap10::{
    abbrev_is_ambiguous, abbrev_meanings, abbrevs_at_offset, business_days_until,
    checkpoint_schedule, compass_point, countdown_parts, current_prayer, evaluate_roster,
    event_clashes, event_readiness, event_timeline, fastest_segment, fraction_checkpoints,
    great_circle_km, lap_analytics, lap_deltas, lap_histogram, lap_pace, lap_percentile,
    lap_rolling_mean_ms, lap_splits_ms, local_mean_time_offset_min, longest_event_gap, next_event,
    next_prayer, offset_vs_mean_time_min, prayer_calendar_at, prayer_times, prayer_times_at,
    project_finish, qibla_bearing_deg, qibla_distance_km, recovery_days_after_nights,
    required_pace, resolve_abbrev, roster_fairness, roster_pattern, roster_spans,
    rotation_direction, sample_zone_history, schedule_event_tasks, slowest_segment, split_kind,
    AbbrevMeaning, AsrFactor, Checkpoint, CountdownParts, EventReadiness, EventTask, FatigueRules,
    HighLatitudeRule, LapAnalytics, OffsetEra, PlannedEvent, Prayer, PrayerMethod, PrayerOptions,
    PrayerTimes, RosterFairness, RosterFatigue, RosterViolation, Rotation, ScheduledTask,
    ShiftSpan, SplitKind, TwilightRule, ViolationKind, WorkerLoad, ZoneHistory,
    DEFAULT_REMINDER_OFFSETS_SECS, KAABA_LAT_DEG, KAABA_LON_DEG, MAX_ABBREV_CHARS, MAX_CHECKPOINTS,
    MAX_EVENTS, MAX_EVENT_NAME_CHARS, MAX_EVENT_TASKS, MAX_LAP_SAMPLES, MAX_PRAYER_CALENDAR_DAYS,
    MAX_ROSTER_SHIFTS, MAX_ZONE_ERAS, SAMPLE_ZONE_HISTORIES, TZ_ABBREVIATIONS,
};

pub use leap11::{
    adaptive_focus_minutes, alertness_score, announce_countdown, announce_duration, announce_time,
    blue_moon_months, braille_digits, braille_time, break_debt_min, brown_lunation_number,
    chime_schedule, coalesce_announcements, computus_elements, core_overlap_minutes, cutover_for,
    cutover_side, date_from_roman, days_to_julian_date, detect_conflicts, english_dual_year_label,
    english_legal_year, era_years, fairness_metrics, focus_protocol, free_gaps_after,
    full_moon_name, gnomon_angle_deg, handoff_windows, haptic_time_pattern,
    historical_to_gregorian, interruption_recovery, is_supermoon_approx, japanese_era,
    julian_date_to_days, julian_gregorian_offset_days, moon_phase_calendar, morse_time,
    new_style_to_old_style, old_style_to_new_style, plan_focus_day, plan_rotation, planetary_hours,
    planetary_ruler_at, rank_windows_by_alertness, resolve_conflicts, roman_date, roman_numeral,
    score_slots, shadow_length, slot_pain, sundial_hour_line_deg, temporal_hours, weekday_ruler,
    AnnounceVerbosity, CalendarCutover, Chime, ComputusElements, ConflictEvent, ConflictPlan,
    CutoverSide, EraYears, EventConflict, EventResolution, FairnessMetrics, FairnessParticipant,
    FocusBlockKind, FocusDayBlock, FocusDayPlan, FocusOutcome, FocusProtocol, HapticPulse,
    InterruptionRecovery, JapaneseEra, MoonPhaseEvent, MoonQuarter, PainBreakdown,
    PendingAnnouncement, PlanetaryHour, ResolutionAction, RomanDate, RomanMarker, RotationPlan,
    RotationWeek, SlotCandidate, SlotScore, TemporalHours, ANOMALISTIC_MONTH_DAYS,
    CALENDAR_CUTOVERS, CHALDEAN_ORDER, FOCUS_PROTOCOLS, JAPANESE_ERAS, MAX_ANNOUNCEMENT_BATCH,
    MAX_ANNOUNCE_CHARS, MAX_CONFLICT_EVENTS, MAX_CONFLICT_SEARCH_NODES, MAX_EXACT_CONFLICT_EVENTS,
    MAX_FAIRNESS_CANDIDATES, MAX_FAIRNESS_PARTICIPANTS, MAX_FOCUS_BLOCKS, MAX_FOCUS_WINDOWS,
    MAX_MOON_PHASES, MAX_ROTATION_WEEKS, SYNODIC_MONTH_DAYS,
};

pub use leap12::{
    analyse_itinerary, autocorrelation, bin_packing, change_points, consistency_report,
    date_spread, describe_rrule2, dominant_period, eclipse_outlook, eclipse_season,
    expand_recurrence_set, expand_rrule2, format_rrule2, holt_forecast, hungarian_assignment,
    interval_colouring, knapsack_time, markov_transitions, meeting_drift,
    merged_transition_calendar, next_in_recurrence_set, next_rrule2_occurrence, offset_clusters,
    parse_rrule2, planet_position, planet_positions, planet_visibility_at, precession_deg,
    recurrence_set_overlap, rrule2_occurrences_between, seasonal_indices, sequence_deadline_jobs,
    streak_survival, transition_clusters, upcoming_eclipse_possibilities, zodiac_sign, Assignment,
    BinPackStrategy, BinPacking, ChangePoint, ConsistencyReport, DateSpread, DeadlineJob,
    DriftOccurrence, EclipseKind, EclipseOutlook, HoltForecast, IntervalColouring, ItineraryLeg,
    ItineraryReport, JobSequence, KnapsackItem, KnapsackPlan, MarkovReport, MergedTransition,
    Planet, PlanetPosition, PlanetVisibility, RecurrenceSet, ResolvedLeg, Rrule2, Rrule2Freq,
    StreakSurvival, DRACONIC_MONTH_DAYS, ECLIPSE_YEAR_DAYS, MAX_ASSIGNMENT_DIM, MAX_BY_LIST,
    MAX_COLOUR_INTERVALS, MAX_FORECAST_STEPS, MAX_ITINERARY_LEGS, MAX_KNAPSACK_CAPACITY_MIN,
    MAX_OPT_ITEMS, MAX_PLAN_CITIES, MAX_RRULE2_CHARS, MAX_RRULE2_OCCURRENCES, MAX_SERIES_POINTS,
    MAX_SET_COMPONENTS, SAROS_DAYS, SYNODIC_MONTH_DAYS2,
};

pub use leap13::{
    add_working_days13, airmass, allan_deviation, angular_separation_deg, bengali_from_gregorian,
    berkeley_average, bridge_days, bright_star, classify_allan_slope, cristian_estimate,
    date_from_lilian, date_from_rata_die, discordian_from_gregorian, earth_days_to_sols,
    ecliptic_to_equatorial, equatorial_to_ecliptic, equatorial_to_galactic,
    equatorial_to_horizontal, era_years13, extinction_mag, french_republican_from_gregorian,
    french_republican_leap, galactic_to_equatorial, gregorian_from_bengali,
    gregorian_from_discordian, gregorian_from_french_republican, gregorian_from_saka, holiday_set,
    holidays_in_year, horizontal_to_equatorial, is_working_day13, kalman_clock_run, lilian_date,
    lilian_date_checked, local_sidereal_deg, long_weekends, mars_time, marzullo_intersection,
    mean_obliquity_deg, merge_holiday_calendars, next_holiday, nth_working_day_of_month,
    ntp_estimate, periodic_feasibility, position_angle_deg, precess_from_j2000, rata_die,
    rata_die_checked, refraction_arcmin, resolve_holiday, rise_set, saka_from_gregorian,
    simulate_alarms, snooze_monte_carlo, sols_to_earth_days, steering_plan, transit_times,
    visible_stars, working_days_between13, AllanPoint, BengaliDate, BerkeleyResult, BridgeDay,
    BrightStar, ClockFilter, ClockNoise, CristianEstimate, DiscordianDate, DozeWindow, EasterKind,
    Equatorial, EraYears13, FilterSelection, FrenchRepublicanDate, Galactic, Holiday, HolidayDef,
    HolidayRule, Horizontal, KalmanClock, LongWeekend, MarsTime, MarzulloResult, NtpEstimate,
    NtpSample, ObservedShift, PeerInterval, PeriodicFeasibility, PeriodicTask, RiseSet, SakaDate,
    SimAlarm, SimEvent, SimEventKind, SimPolicy, SimReport, SnoozeMonteCarlo, StarVisibility,
    SteeringPlan, TransitTimes, BENGALI_MONTHS, BRIGHT_STARS, DISCORDIAN_SEASONS, ENGLAND_HOLIDAYS,
    FRENCH_REPUBLICAN_MONTHS, MAX_ALLAN_SAMPLES, MAX_DOZE_WINDOWS, MAX_HOLIDAY_RULES,
    MAX_HOLIDAY_YEARS, MAX_KALMAN_UPDATES, MAX_MONTE_CARLO_DAYS, MAX_PERIODIC_TASKS,
    MAX_SIM_ALARMS, MAX_SIM_EVENTS, MAX_SYNC_PEERS, SAKA_MONTHS, SOL_SECS, US_FEDERAL_HOLIDAYS,
};

pub use leap14::{
    accrued_interest, add_iso_weeks, adjust_date, asof_align, cron_fires_in_zone,
    cron_next_in_zone, cutover_classify, cutover_classify_checked, cutover_preset,
    cutover_skipped_days, date_from_iso_week_date, day_count_fraction, eclipse_season_centres,
    eclipse_series_members, ewma, fill_gaps, format_iso_week_date, format_leap_seconds_file,
    format_posix_tz, format_posix_tz_checked, gregorian_from_islamic14, gregorian_from_julian14,
    gregorian_from_revised_julian, hebrew_leap_year, hebrew_month_lengths, hebrew_new_year,
    hebrew_year_kind, historical_to_gregorian14, islamic_from_gregorian14, islamic_year_length,
    iso_week_date, iso_week_date_checked, iso_week_span, iso_weeks_in_year,
    julian_from_gregorian14, leap_days_between, leap_file_expired, leap_second_info,
    leap_smear_offset_secs, leap_smear_ppm, lttb_downsample, moon_quarters_between, moon_state14,
    next_conjunction, next_moon_quarter, parse_iso_week_date, parse_leap_seconds_file,
    posix_next_transition, posix_offset_segments, posix_resolve_local, resample_series,
    retrograde_intervals, revised_julian_from_gregorian, revised_julian_leap, rolling_stat,
    series_diff, series_summary14, settlement_date, sidereal_period_days,
    swedish_1712_feb30_gregorian, synodic_period_days, tai_minus_utc_from, tai_to_unix14,
    tz_write_zone_from_parsed, tz_write_zone_from_parsed_checked, unix_to_tai14,
    utc_day_length_secs, utc_label_with_leap, validate_tz_write_zone, write_tzif, BucketAgg,
    BusinessCalendar14, CronDstPolicy, CutoverPreset, CutoverSide14, DateAdjustment, DayCount,
    GapFoldPolicy, HebrewNewYear, HebrewYearKind, IslamicVariant, IsoWeekDate, LeapSecondEntry,
    LeapSecondInfo, LeapSecondsFile, LocalResolution14, MoonQuarter14, MoonState14,
    OffsetSegment14, RetrogradeInterval, RollingStat, SeriesMember, SeriesSummary14, TsBucket,
    TsPoint, TzWriteType, TzWriteZone, CUTOVER_PRESETS, INEX_DAYS, LEAP_SECOND_TABLE,
    MAX_BUSINESS_HOLIDAYS, MAX_CONJUNCTION_SCAN_DAYS, MAX_CRON_DST_FIRES,
    MAX_CRON_DST_SEARCH_MINUTES, MAX_CRON_DST_TOTAL_SEARCH_MINUTES, MAX_LEAP_FILE_CHARS,
    MAX_LEAP_FILE_ENTRIES, MAX_OFFSET_SEGMENTS, MAX_RESAMPLE_BUCKETS, MAX_RETROGRADE_SCAN_DAYS,
    MAX_SERIES_MEMBERS, MAX_SETTLE_DAYS, MAX_TS_POINTS, MAX_TZIF_ABBREV_CHARS,
    MAX_TZIF_WRITE_LEAPS, MAX_TZIF_WRITE_TRANSITIONS, MAX_TZIF_WRITE_TYPES, MAX_UNIX_MAGNITUDE,
    SAROS_DAYS14, TRITOS_DAYS,
};

pub use leap15::{
    add_duration15, armenian_from_gregorian15, bahai_from_gregorian15, bmca_best, compare_bmca,
    decompose_duration15, duration_ratio15, egyptian_from_gregorian15, era_years15,
    fasli_from_gregorian15, format_duration15, gregorian_from_armenian15, gregorian_from_bahai15,
    gregorian_from_egyptian15, gregorian_from_fasli15, gregorian_from_nanakshahi15, mtie_series15,
    nanakshahi_from_gregorian15, oncalendar_next15, oncalendar_parse15, parse_go_duration15,
    parse_systemd_timespan15, parse_verbose_duration15, phase_noise_jitter15, plural_category15,
    ptp_accuracy_bound_ns, ptp_announce_timeout_secs, ptp_apply_correction, ptp_clock_class_label,
    ptp_offset_delay, ptp_peer_delay, ptp_state_recommendation, relative_time15, round_duration15,
    satellite_look_angles15, satellite_passes15, satellite_state15, satellite_sunlit15,
    scale_duration15, simulate_ptp_servo, split_duration15, tdev_series15, tie_stats15,
    timing_mask_check15, tle_checksum15, tle_parse15, BahaiDate15, BmcaDataset, DurationPart15,
    DurationStyle15, DurationUnit15, EraYears15, FasliDate15, HoldoverModel, LookAngles15,
    MaskCheck15, MaskPoint15, MtiePoint15, NanakshahiDate15, Observer15, OnCalendar15,
    PdelayExchange, PdelayMeasurement, PhaseNoiseJitter15, PhaseNoisePoint15, PluralCategory15,
    PluralLocale15, PtpExchange, PtpMeasurement, PtpPortState15, PtpServoConfig, PtpServoReport,
    RoundMode15, SatellitePass15, SatelliteState15, TdevPoint15, TieStats15, Tle15,
    WanderingDate15, ARMENIAN_MONTHS15, BAHAI_MONTHS15, EARTH_MU_KM3_S2, EARTH_RADIUS_KM15,
    EGYPTIAN_MONTHS15, FASLI_MONTHS15, MAX_DURATION_CHARS, MAX_DURATION_NS15, MAX_HOLDOVER_SAMPLES,
    MAX_MASK_POINTS, MAX_ONCALENDAR_CHARS, MAX_ONCALENDAR_NEXT, MAX_ONCALENDAR_YEARS, MAX_PASSES,
    MAX_PASS_WINDOW_SECS, MAX_PHASE_NOISE_POINTS, MAX_PHASE_SAMPLES, MAX_PTP_LEG_NS, MAX_PTP_PEERS,
    MAX_SERVO_STEPS, MAX_TAU_POINTS, MAX_TLE_CHARS, MAX_UNIX_MAGNITUDE15, NANAKSHAHI_MONTHS15,
};

pub use leap16::{
    gps_time_of_week16, gps_week_rollover16, karana_name16, lahiri_ayanamsa16, meteor_activity16,
    meteor_outlook16, meteor_peak_unix16, meteor_rate_estimate16, nakshatra_end16,
    next_meteor_peak16, nmea_build_sentence16, nmea_checksum16, nmea_dop_rating16,
    nmea_fix_quality_label16, nmea_format_coordinate16, nmea_parse_coordinate16, nmea_parse_date16,
    nmea_parse_gga16, nmea_parse_gll16, nmea_parse_gsa16, nmea_parse_gsv16, nmea_parse_rmc16,
    nmea_parse_sentence16, nmea_parse_time16, nmea_parse_vtg16, nmea_parse_zda16,
    nmea_talker_label16, ntp_client_request16, ntp_decode16, ntp_dispersion_at16, ntp_encode16,
    ntp_fixed16_to_secs16, ntp_kiss_code16, ntp_kiss_meaning16, ntp_origin_matches16,
    ntp_poll_interval_secs16, ntp_precision_secs16, ntp_reference_id_label16,
    ntp_root_distance_secs16, ntp_secs_to_fixed16, ntp_secs_to_ufixed16, ntp_server_response16,
    ntp_stratum_label16, ntp_validate16, panchanga16, quartz_next16, quartz_parse16,
    retry_schedule16, tithi_end16, Backoff16, BackoffRng16, BreakerState16, CircuitBreaker16,
    FixedWindow16, Gcra16, Jitter16, LimitDecision16, MeteorOutlook16, MeteorShower16, NmeaGga16,
    NmeaGll16, NmeaGsa16, NmeaGsv16, NmeaRmc16, NmeaSatellite16, NmeaSentence16, NmeaVtg16,
    NmeaZda16, NtpExtension16, NtpIssue16, NtpLeap16, NtpMode16, NtpPacket16, NtpTimestamp16,
    Panchanga16, QuartzCron16, QuartzDom16, QuartzDow16, RetrySchedule16, SlidingWindow16,
    TokenBucket16, GPS_EPOCH_UNIX16, KARANA_MOVABLE16, MAX_GSV_SATS16, MAX_METEOR_RESULTS16,
    MAX_NMEA_CHARS16, MAX_NMEA_FIELDS16, MAX_NTP_EXTENSIONS16, MAX_NTP_PACKET16,
    MAX_QUARTZ_CHARS16, MAX_QUARTZ_OCCURRENCES16, MAX_QUARTZ_SEARCH_DAYS16, MAX_RETRY_ATTEMPTS16,
    MAX_UNIX_MAGNITUDE16, MAX_WINDOW_EVENTS16, METEOR_SHOWERS16, NAKSHATRA_NAMES16,
    NTP_UNIX_EPOCH_OFFSET16, TITHI_NAMES16, VARA_NAMES16, YOGA_NAMES16,
};

pub use leap17::{
    causal_history_first_violation17, chinese_add_months17, chinese_festivals17,
    chinese_from_gregorian17, chinese_leap_month17, chinese_month_days17, chinese_new_year17,
    chinese_year_days17, chinese_year_name17, dcf77_decode17, dcf77_encode17, edtf_contains17,
    edtf_format17, edtf_parse17, edtf_parse_interval17, edtf_parse_set17, edtf_union_bound17,
    gregorian_from_chinese17, jjy_decode17, jjy_encode17, jjy_leap_second_kind17, ksuid_decode17,
    ksuid_encode17, metronome_schedule17, midi_bpm_from_us_per_quarter17, midi_format_division17,
    midi_note_ticks17, midi_parse_division17, midi_us_per_quarter_from_bpm17, polyrhythm17,
    quantise_time17, radio_frame_unix17, radio_pulse_ms17, radio_symbol_from_pulse17, radio_time17,
    tap_tempo_bpm17, ulid_decode17, ulid_encode17, uuid_format17, uuid_parse17, uuid_unix_ms17,
    uuid_v1_to_v6_17, uuid_v6_17, uuid_v6_to_v1_17, uuid_v7_17, uuid_version17, wwvb_decode17,
    wwvb_encode17, Causal17, CausalEvent17, ChineseDate17, ChineseFestivals17, EdtfDate17,
    EdtfInterval17, EdtfPrecision17, Hlc17, Lamport17, MetronomeClick17, MidiDivision17,
    PolyrhythmHit17, RadioSignal17, RadioTime17, RollbackPolicy17, SnowflakeGenerator17,
    SnowflakeLayout17, TempoEvent17, TempoMap17, TrueTime17, VectorClock17, VersionVector17,
    CHINESE_BRANCHES17, CHINESE_FIRST_YEAR17, CHINESE_LAST_YEAR17, CHINESE_STEMS17,
    CHINESE_ZODIAC17, KSUID_EPOCH17, MAX_BEATS17, MAX_CAUSAL_EVENTS17, MAX_CLOCK_NODES17,
    MAX_EDTF_CHOICES17, MAX_GENERATED_IDS17, MAX_TEMPO_EVENTS17, MAX_TEXT17, MAX_UNIX_MAGNITUDE17,
    UUID_EPOCH_OFFSET_100NS17,
};

pub use leap18::{
    a_over_rstar_from_density18, amplitude_decay_q18, aztec_bearer_after18,
    aztec_combination_occurs18, aztec_default_correlation18, aztec_from_gregorian18,
    balance_amplitude18, beat_error_ms18, beat_interval18, best_compound_gears18, best_gear_pair18,
    binned_fold18, bph_to_hz18, calendar_round_position18, cds_order18, circular_error_factor18,
    daily_aliases18, days_until_pawukon18, days_until_zero_error18, dft_power18, dominant_period18,
    escape_wheel_rph18, false_alarm_prob18, fit_ephemeris18, fit_quadratic_ephemeris18, fit_rate18,
    fit_sinusoid18, flowshop_completion18, flowshop_lower_bound18, flowshop_makespan18,
    flowshop_total_flow18, flowshop_utilisation18, gear_output_rph18, gear_ratio_f64_18,
    gear_train_ratio18, gravity_at18, gravity_rate18, gregorian_from_aztec18, hz_to_bph18,
    ingress_duration_hours18, johnson_order18, length_frac_to_correct18, lomb_scargle18,
    lomb_scargle_grid18, nearest_epoch18, neh_order18, next_aztec_reading18, next_galungan18,
    next_kuningan18, next_pagerwesi18, next_saraswati18, next_transit18, next_weton18,
    normal_cdf18, oc_residuals18, pawukon_festivals_between18, pawukon_from_gregorian18,
    pdm_best_period18, pdm_theta18, pendulum_bph18, pendulum_length18, pendulum_period18,
    pendulum_period_amplitude18, pert_analyse18, pert_completion_prob18, pert_deadline_for_prob18,
    pert_expected18, pert_variance18, phase_fold18, planet_radius_earth18, positional_spread18,
    power_for_fap18, power_reserve_hours18, predicted_transit_sigma18, project_error18,
    quadratic_period_at18, radius_ratio_from_depth18, rate_from_length_frac18, rate_secs_per_day18,
    rating_nut_turns18, ratio_convergents18, secs_to_nearest_transit18, spectral_window18,
    string_length18, thermal_rate18, transit_depth_ppm18, transit_duration_hours18,
    transit_duty_cycle18, transit_phase18, transit_snr18, transit_time18, transits_between18,
    transits_needed18, valid_gregorian18, weton_label18, AztecCorrelation18, AztecDate18,
    EphemerisFit18, FlowJob18, GearPair18, Pawukon18, PawukonFestival18, PertResult18,
    PertSchedule18, PertTask18, PhaseBin18, QuadraticFit18, RateFit18, RateObs18, SinusoidFit18,
    SpectralPeak18, TimeSample18, TimedTransit18, TransitEphemeris18, CALENDAR_ROUND_DAYS18,
    MAX_FLOW_JOBS18, MAX_FLOW_MACHINES18, MAX_GEAR_PAIRS18, MAX_GEAR_TEETH18, MAX_NEH_JOBS18,
    MAX_PERT_EDGES18, MAX_PERT_TASKS18, MAX_PHASE_BINS18, MAX_RATE_OBS18, MAX_SPECTRAL_GRID18,
    MAX_SPECTRAL_SAMPLES18, MAX_SPECTRAL_WORK18, MAX_TIMED_TRANSITS18, MAX_TRANSITS18,
    MAX_UNIX_MAGNITUDE18, PANCAWARA18, PANCA_NEPTU18, PASARAN18, PAWUKON_DAYS18, SAPTAWARA18,
    SAPTA_NEPTU18, STANDARD_GRAVITY18, TONAL_SIGNS18, WUKU18, XIUH_MONTHS18, YEAR_BEARER_SIGNS18,
};

pub use leap19::{
    bp_to_calendar19, calendar_to_bp19, calibrate_radiocarbon19, crossdate19, decay_age19,
    decay_remaining19, decode_cbor_epoch19, decode_msgpack_timestamp19, encode_cbor_epoch19,
    encode_msgpack_timestamp19, f14c_from_age_bp19, format_asn1_generalized_time19,
    format_asn1_utc_time19, format_gtfs_date19, format_gtfs_time19, format_tz_offset19,
    gleichlaeufigkeit19, glonass_from_unix19, glonass_to_unix19, gnss_convert19, gnss_minus_utc19,
    gnss_resolve_week19, gnss_scale_seconds19, gnss_truncated_week19, gnss_unix_from_scale19,
    gnss_unix_from_week_tow19, gnss_week_tow19, gtfs_active_services19, gtfs_departures19,
    gtfs_frequency_departures19, gtfs_headway_stats19, gtfs_next_departure19,
    gtfs_service_active19, gtfs_service_days_between19, gtfs_trip_summary19, mean_sensitivity19,
    parse_asn1_generalized_time19, parse_asn1_utc_time19, parse_gtfs_calendar19,
    parse_gtfs_calendar_dates19, parse_gtfs_date19, parse_gtfs_frequencies19,
    parse_gtfs_stop_times19, parse_gtfs_time19, parse_opening_hours19, parse_tz_offset19,
    parse_tz_source19, pmc_from_f14c19, pointer_years19, radiocarbon_age_bp19, ring_index19,
    ring_lag1_autocorr19, serial_add19, serial_compare19, serial_is_newer19, soa_timer_issues19,
    tz_format_abbrev19, tz_offset_at19, tz_resolve_zone19, tz_transitions19, CalibrationPoint19,
    GnssScale19, GtfsCalendar19, GtfsCalendarDate19, GtfsFrequency19, GtfsStopTime19,
    OpeningHours19, OpeningRule19, ProtoDuration19, ProtoTimestamp19, RadiocarbonScale19,
    SoaTimerIssue19, TzLink19, TzOn19, TzRule19, TzRulesRef19, TzSource19, TzTimeSuffix19,
    TzTransition19, TzUntil19, TzZone19, TzZoneLine19, MAX_CALIBRATION_POINTS19,
    MAX_CROSSDATE_WORK19, MAX_FREQUENCY_DEPARTURES19, MAX_GTFS_CHARS19, MAX_GTFS_FIELDS19,
    MAX_GTFS_ID_CHARS19, MAX_GTFS_ROWS19, MAX_GTFS_TIME_SECS19, MAX_NEXT_CHANGE_DAYS19,
    MAX_OPENING_HOURS_CHARS19, MAX_OPENING_RANGES19, MAX_OPENING_RULES19, MAX_RING_SERIES19,
    MAX_SERVICE_SPAN_DAYS19, MAX_TZ_COMPILE_YEARS19, MAX_TZ_ENTRIES19, MAX_TZ_SOURCE_CHARS19,
    MAX_TZ_SOURCE_LINES19, MAX_TZ_TRANSITIONS19, MAX_TZ_ZONE_LINES19, MAX_UNIX_MAGNITUDE19,
    MAX_WIRE_BYTES19, PROTO_DURATION_MAX19, PROTO_TIMESTAMP_MAX19, PROTO_TIMESTAMP_MIN19,
    TZ_MAX_YEAR19, TZ_MIN_YEAR19,
};

pub use leap20::{
    accumulated_gdd20, add_velocities20, age_from_ratio20, altitude_rate_gain20,
    annual_mean_insolation20, ar_ar_age_years20, barker_time_secs20, bateman_chain20,
    beta_from_rapidity20, callippic_position20, chilling_hours20, climatic_precession20,
    concordia_point20, contracted_length20, cooling_degree_days20, coordinate_time20,
    daily_insolation20, daughter_parent_ratio20, dew_point_c20, dilated_survival20,
    dionysian_cycles20, discordance_percent20, discordia_upper_intercept20, distance_factor20,
    diurnal_range_stats20, doomsday_weekday20, doomsday_weekday_of_date20, doppler_factor20,
    earth_history_calendar20, earth_history_fraction20, eccentric_anomaly_from_true20,
    equilibrium_kind20, escape_speed20, flown_clock_ns20, format_age_ma20, freeze_thaw_cycles20,
    frost_free_season20, gdd_reached_day20, geo_unit_at_ma20, geo_unit_by_name20,
    geo_units_at_ma20, geometric_day_length_hours20, gps_rate_budget20, gravitational_redshift20,
    growing_degree_days20, growing_degree_days_sine20, growing_season20, heat_index_f20,
    heating_degree_days20, hill_radius_m20, hohmann_transfer20, humidex20, hyperbolic_anomaly20,
    hyperbolic_true_anomaly20, ingrowth_time20, isochron_fit20, julian_period_from_cycles20,
    julian_period_year20, k_ar_age_years20, k_ar_ratio20, kepler_eccentric_anomaly20,
    lorentz_gamma20, mean_anomaly20, mean_chron_duration_ma20, mean_motion20,
    milankovitch_elements20, nearest_period_boundary20, orbital_period_secs20, orbital_radius20,
    pb207_pb206_age_years20, phase_wait_secs20, polarity_at_ma20,
    pole_equator_crossover_obliquity20, proper_time20, rapidity20, reversals_between_ma20,
    roche_limit_m20, rocket_after_proper20, rocket_flip_and_burn20, rocket_to_beta20,
    schwarzschild_rate20, seasonal_contrast20, solar_declination_deg20, summer_half_insolation20,
    synodic_period_secs20, time_of_flight_secs20, transient_activity_ratio20, transverse_doppler20,
    true_anomaly20, true_anomaly_from_eccentric20, twin_paradox20, utah_chill_total20,
    utah_chill_unit20, vis_viva_speed20, wind_chill_f20, ConcordiaPoint20, DayTemps20,
    DecaySystem20, Equilibrium20, EraSystem20, GeoRank20, GeoUnit20, GpsRateBudget20,
    HohmannTransfer20, IsochronFit20, IsochronPoint20, OrbitalElements20, Polarity20,
    PolarityChron20, RocketFlight20, AU_METRES20, EARTH_MU20, EARTH_RADIUS20, GEOLOGIC_EONS20,
    GEOLOGIC_EPOCHS20, GEOLOGIC_ERAS20, GEOLOGIC_PERIODS20, JULIAN_PERIOD_YEARS20,
    JULIAN_YEAR_SECS20, MAX_AGE_MA20, MAX_CHAIN_MEMBERS20, MAX_INSOLATION_SAMPLES20,
    MAX_ISOCHRON_POINTS20, MAX_KEPLER_ECC20, MAX_TEMP_DAYS20, POLARITY_CHRONS20, SOLAR_CONSTANT20,
    SPEED_OF_LIGHT20, STANDARD_GRAVITY20, SUN_MU20, U238_U23520,
};

pub use leap21::{
    acceleration_transition_redshift21, age_at_redshift_gyr21, age_fraction_at_redshift21,
    age_of_universe_gyr21, age_replacement_cost_rate21, all_red_interval_secs21,
    allen_cunneen_mean_wait21, angular_diameter_distance_mpc21, angular_scale_kpc_per_arcsec21,
    audio_buffer_latency_ms21, audio_frames_for_ms21, availability21, availability_from_downtime21,
    availability_nines21, baud_error_ppm21, baud_error_tolerable21, binary_roemer_delay_secs21,
    burn_in_benefit21, can_bus_load21, can_frame_bits21, cepheid_abs_mag21, cepheid_distance_pc21,
    cmb_temperature_k21, comoving_distance_mpc21, coordination_offset_secs21,
    cosmology_distance_modulus21, critical_density_kg_m3_21, deceleration_parameter21,
    degree_of_saturation21, density_ratio_from_pulsation21, dilemma_zone_m21,
    distance_from_modulus_pc21, distance_modulus21, downtime_secs_per_year21,
    duty_cycle_messages_per_hour21, duty_cycle_min_interval_ms21, effective_fps21,
    einstein_delay_secs21, erlang_b21, erlang_c21, event_horizon_mpc21, expansion_rate_e21,
    expected_shortage21, fit_from_mtbf_hours21, foreground_background_response21,
    frame_duration_ms21, frame_intervals_spanned21, gamma21, gap_acceptance_capacity_veh_h21,
    glitch_recovery21, green_splits_secs21, hubble_at_redshift21, hubble_distance_mpc21,
    hubble_time_gyr21, i2c_max_pullup_ohms21, i2c_rise_time_ns21, i2c_transfer_secs21,
    incremental_delay_secs21, input_lag_total_ms21, k_out_of_n_reliability21, kingman_mean_wait21,
    lane_capacity_veh_h21, level_of_service21, littles_law_number21, littles_law_time21,
    ln_gamma21, lookback_time_gyr21, lora_max_payload_for_budget21, luminosity_distance_mpc21,
    main_sequence_lifetime_years21, matter_radiation_equality_redshift21, md1_mean_wait21,
    mg1_mean_wait21, mm1_metrics21, mm1_prob_wait_over21, mm1_wait_quantile21, mm1k_metrics21,
    mmc_metrics21, mmc_service_level21, mmc_wait_quantile21, ms_until_vsync21, mtbf_estimate21,
    mtbf_hours_from_fit21, nr_slot_duration_ms21, nr_subcarrier_spacing_khz21,
    nr_symbol_duration_us21, nyquist_hz21, offered_load_erlangs21, omega_m_at_redshift21,
    operational_availability21, optimal_replacement_age21, parallel_reliability21,
    parallel_units_needed21, particle_horizon_mpc21, pcm_bitrate21, pedestrian_clearance_secs21,
    pedestrian_phase_secs21, poisson_cdf21, priority_mean_waits21, processor_sharing_response21,
    pulldown_video_fps21, pulsar_age_for_braking21, pulsar_braking_index21, pulsar_by_name21,
    pulsar_characteristic_age_years21, pulsar_death_parameter21, pulsar_light_cylinder_m21,
    pulsar_next_pulse_unix21, pulsar_pdot_after_years21, pulsar_period_after_years21,
    pulsar_phase21, pulsar_rotational_energy_j21, pulsar_spindown_luminosity_w21, pulsar_state21,
    pulsar_surface_field_gauss21, pulsation_constant_days21, pulse_toa_residual_secs21, pwm_duty21,
    pwm_resolution_bits21, queue_at_end_of_red21, queue_clearance_secs21,
    redshift_drift_cm_s_per_decade21, redshift_of_cmb_temperature21, redshift_of_scale_factor21,
    renewal_expected21, resampled_frames21, residual_queue_veh21, roche_lobe_fraction21,
    rr_lyrae_abs_mag21, run_to_failure_cost_rate21, sample_clock_drift_samples21, scale_factor21,
    secs_per_sample_slip21, series_reliability21, servers_for_service_level21, servo_angle_deg21,
    servo_pulse_us21, shapiro_delay_secs21, shutter_angle_deg21, shutter_exposure_ms21,
    signal_plan21, spares_needed21, spi_transfer_secs21, sqrt_staffing21, startup_lost_time_secs21,
    stellar_luminosity_solar21, transverse_comoving_distance_mpc21, trunks_for_blocking21,
    tx_charge_mah21, uart_actual_baud21, uart_best_divider21, uniform_delay_secs21,
    webster_cycle_secs21, yellow_interval_secs21, Bathtub21, BathtubPhase21, Cosmology21,
    FiniteQueue21, I2cMode21, LevelOfService21, LoraConfig21, PriorityClass21,
    PulsarCatalogueEntry21, PulsarState21, QueueMetrics21, SignalPhase21, SignalPlan21,
    UartConfig21, Weibull21, JULIAN_YEAR_SECS21, MAX_ITEMS21, MAX_REDSHIFT21, MAX_SERVERS21,
    MAX_TEXT21, MAX_UNIX_MAGNITUDE21, PARSEC_M21, PULLDOWN_FIELDS21, PULSAR_CATALOGUE21,
    PULSAR_INERTIA21, SOLAR_GM_OVER_C3_SECS21, SPEED_OF_LIGHT21,
};
pub use leap22::{
    accelerated_aging_factor22, accumulation_ratio22, activation_energy_from_rates22,
    adjusted_body_weight22, arrhenius_k22, arrhenius_rate_ratio22, auc_tau_steady22, average_css22,
    battery_pack22, bioavailability_from_auc22, biot_number22, bsa_mosteller22, c_rate_current22,
    c_rate_of_current22, capacity_after_cycles22, cc_cv_total_time22, charge_time_cc22,
    charge_time_from_power22, clearance_from_vd_ke22, cockcroft_gault22, conc_after_doses22,
    conduction_flux_w_m2_22, conduction_time_secs22, coulomb_count_soc22, cv_charge_added_ah22,
    cv_taper_current22, cv_time_to_current22, cycles_to_capacity_fraction22, d_at_temp22,
    d_value_time22, degree_minutes_above22, delayed_trough22, depth_of_discharge22,
    discharge_time_hours22, dose_for_target_peak22, dose_schedule22, dosing_interval_for_ratio22,
    elimination_rate_from_half_life22, energy_density_wh_l22, energy_wh22,
    equivalent_full_cycles22, equivalent_time_at_ref22, f0_integral22, flip_flop22,
    fourier_number22, fraction_steady_state_at22, half_cooling_time22, half_life_from_rate22,
    half_life_from_two_concs22, heating_time_secs22, hepatic_clearance22,
    ideal_body_weight_devine22, infusion_conc22, infusion_css22, infusion_stop_conc22,
    internal_heating_w22, iv_bolus_auc22, iv_bolus_auc_to_time22, iv_bolus_conc22,
    ke_from_clearance_vd22, ke_from_two_concs22, layer_resistance22, lethality_integral22,
    lethality_rate22, loading_dose22, log_reduction22, lumped_tau_secs22, lumped_valid22,
    maintenance_dose_rate22, mean_kinetic_temp_c22, newton_k_from_reading22, newton_rate22,
    newton_temp22, newton_time_to_temp22, oral_cmax22, oral_conc22, oral_tmax22,
    pasteurization_units22, peak_trough_ratio22, penetration_depth_m22, peukert_capacity_ah22,
    peukert_exponent_from_tests22, peukert_runtime_hours22, q10_from_rates22, radiative_power_w22,
    ragone_time_hours22, round_trip_efficiency22, runtime_from_power22,
    self_discharge_half_life_months22, self_discharge_soc22, sensible_heat_j22,
    shelf_life_at_temp_q10_22, slab_centre_ratio22, soc_after_discharge22,
    soc_exponential_charge22, specific_energy_wh_kg22, specific_power_w_kg22,
    steady_state_peak_trough22, survivors22, terminal_half_life22, terminal_voltage22,
    thermal_diffusivity22, time_to_conc_decay22, time_to_fraction_steady_state22,
    time_to_soc_exponential22, two_compartment_auc22, two_compartment_conc22,
    two_compartment_mrt22, u_value22, vd_from_clearance_ke22, vss_from_mrt_clearance22,
    washout_time22, BatteryPack22, PeakTrough22, F0_REFERENCE_C22, F0_Z_C22, GAS_CONSTANT22,
    MAX_DOSES22, MAX_ITEMS22, MAX_UNIX_MAGNITUDE22, PU_REFERENCE_C22, PU_Z_C22, STEFAN_BOLTZMANN22,
};
pub use leap22b::{
    a_weighting_db22, absorption_for_rt60_22, active_sonar_margin_db22, alias_freq_hz22,
    aperture_gain22, axial_modes22, bandwidth_for_resolution22, beamwidth_deg22, beat_freq22,
    blind_range_m22, bode_mag_first_order22, bode_mag_second_order22, bode_phase_first_order_deg22,
    bode_phase_second_order_deg22, cents_between22, chirp_slope_hz_s22, closed_pipe_freq22,
    comb_notch_freq22, comb_peak_freq22, critical_distance_m22, damped_freq_rad_s22,
    db_from_linear22, decay_ratio22, delay_margin_secs22, delay_ms_for_distance22,
    delay_ms_for_samples22, discrete_pole22, doppler_shift_hz22, doppler_sound22,
    echo_distance_m22, echo_time_secs22, ess_parabola22, ess_ramp22, ess_step22, eyring_rt60_22,
    first_order_bandwidth_hz22, first_order_rise_time22, first_order_settling_time22,
    first_order_step22, first_order_time_to_fraction22, fmcw_beat_hz22, fmcw_range_m22,
    fopdt_step22, freq_from_wavelength22, gain_crossover_first_order22, gain_margin_db22,
    haas_zone22, integrator_windup_time22, lead_centre_freq_rad_s22, lead_max_phase_deg22,
    leq_db22, lidar_tof_ns22, linear_from_db22, log_decrement22, mach_number22,
    max_unambiguous_range_m22, max_unambiguous_velocity22, mean_free_path_m22, midi_from_freq22,
    millington_sette_rt60_22, natural_freq_from_damped22, node_spacing_m22, note_freq22,
    octave_band_edges22, open_pipe_freq22, overshoot_fraction22, passive_sonar_margin_db22,
    peak_time_secs22, period_ms22, phase_lag_delay_deg22, pressure_from_spl22,
    prf_for_unambiguous_range22, pulse_compression_gain22, pulse_energy_j22, pulses_in_dwell22,
    radar_avg_power_w22, radar_duty_cycle22, radar_max_range_m22, radar_range_m22,
    radar_received_power_w22, radar_two_way_secs22, range_resolution_m22, ratio_from_cents22,
    reflections_per_sec22, resonant_freq_rad_s22, resonant_peak22, room_constant22,
    room_mode_freq22, sabine_rt60_22, sabine_rt60_with_speed22, samples_for_delay22,
    samples_per_time_constant22, schroeder_freq22, second_order_bandwidth_rad_s22,
    second_order_metrics22, second_order_poles22, second_order_rise_time22,
    second_order_settling_time22, second_order_step22, slew_limited_position22, slew_time_secs22,
    sonar_range_m22, sonar_speed_mackenzie22, sonar_transmission_loss_db22, speed_of_sound_air22,
    speed_of_sound_linear22, spl_at_distance22, spl_from_pressure22, spl_sum22, string_freq22,
    string_tension22, tau_from_bandwidth_hz22, third_octave_band_edges22, thorp_absorption_db_km22,
    velocity_from_doppler22, velocity_resolution22, wavelength_m22, zeta_from_log_decrement22,
    zeta_from_overshoot22, ziegler_nichols_reaction22, ziegler_nichols_ultimate22,
    zoh_equivalent_delay_secs22, HaasZone22, PidGains22, SecondOrderMetrics22, ZnController22,
    MAX_ITEMS22B, MAX_MODE22, SPEED_OF_LIGHT22, SPL_REFERENCE_PA22,
};
pub use leap23::{
    absorbance_from_transmittance23, acid_deprotonated_fraction23, activation_delta_g23,
    alfven_speed23, angular_velocity_from_rpm23, autocatalytic_conc23, beer_lambert_absorbance23,
    beta_parameter23, bondi_accretion_rate23, bondi_radius23, branching_expected_total23,
    branching_extinction_probability23, branching_generation_size23, breaker_height_limit23,
    breakup_period23, brune_corner_freq23, brunt_vaisala_freq23, brunt_vaisala_period23,
    bulk_modulus_from_wave_speeds23, cagr23, capillary_rise23, catalytic_efficiency23,
    cavitation_number23, centrifuge_rcf23, centrifuge_rpm23, cheng_prusoff_ki23, chezy_velocity23,
    chirp_mass23, coalescent_pair_tmrca23, coalescent_total_branch_length23, column_void_volume23,
    competitive_apparent_km23, consecutive_b_peak_conc23, consecutive_b_peak_time23,
    consecutive_chain23, consolidation_time23, consolidation_time_factor23, cooling_time23,
    coriolis_parameter23, critical_depth_rect23, critical_vaccination_coverage23, darcy_flux23,
    darcy_head_loss23, darcy_pressure_drop23, debye_length23, deep_water_period23,
    deep_water_phase_speed23, degree_of_consolidation23, delta_g_from_equilibrium23,
    dependency_ratio23, dialysis_half_time23, diffusion_rms_displacement23, diffusion_time23,
    distance_from_sp_interval23, doubling_time23, drift_variance23, dry_adiabatic_lapse_rate23,
    dynamic_pressure23, dynamical_time23, eddington_accretion_rate23, eddington_luminosity23,
    effective_r23, ekman_depth23, ekman_transport23, electrophoresis_time23,
    electrophoretic_mobility23, entrance_length_laminar23, epidemic_doubling_time23,
    equilibrium_constant23, euler_lotka_rate23, exponential_growth23, eyring_delta_g23,
    eyring_rate23, fick_flux23, fill_time23, first_order_conc23, first_order_half_life23,
    first_order_k_from_two_points23, first_order_time_to_fraction23, flow_from_velocity23,
    flow_regime23, foucault_period23, foucault_rate_deg_per_hour23, free_fall_time23,
    friction_factor_colebrook23, friction_factor_haaland23, friction_factor_laminar23,
    friction_factor_swamee_jain23, froude_number23, gaussian_peak_height23, geostrophic_wind23,
    gompertz_inflection_time23, gompertz_makeham_hazard23, gompertz_population23,
    gompertz_survival23, graham_effusion_ratio23, groundwater_travel_time23,
    growth_rate_from_counts23, gutenberg_richter_rate23, gutenberg_richter_return_period23,
    gw_chirp_rate23, gw_freq_before_merger23, gw_inspiral_time_from_separation23,
    gw_separation_from_freq23, gw_strain_amplitude23, gw_time_to_merger_from_freq23,
    gyro_frequency23, gyroradius23, hagen_poiseuille_flow23, hagen_poiseuille_pressure_drop23,
    halving_time23, hardy_weinberg23, hawking_evaporation_time23, hawking_luminosity23,
    hawking_mass_after23, hawking_temperature23, henderson_hasselbalch_ph23,
    herd_immunity_threshold23, heterozygosity_after_drift23,
    heterozygosity_half_life_generations23, hetp23, hill_coefficient23, hill_radius23,
    hill_response23, hydraulic_diameter_rect23, hydraulic_radius_rect_channel23,
    hydrodynamic_radius23, inertial_period23, inverse_compton_cooling_time23, isco_orbital_freq23,
    isco_radius23, jeans_length23, jeans_mass23, joukowsky_head_rise23, joukowsky_pressure_rise23,
    kcat23, kelvin_helmholtz_time23, knudsen_diffusivity23, life_expectancy_from_survival23,
    lineweaver_burk23, logistic_inflection_time23, logistic_max_growth_rate23,
    logistic_population23, logistic_time_to_fraction23, lotka_volterra_equilibrium23,
    lotka_volterra_period23, manning_flow23, manning_velocity23, mean_free_path23,
    mean_molecular_speed23, mean_velocity_from_flow23, membrane_flux23, membrane_lag_time23,
    membrane_permeability23, michaelis_menten_rate23, michaelis_menten_substrate_after23,
    michaelis_menten_time23, minor_loss23, moment_magnitude23, most_probable_speed23,
    mutation_selection_balance_dominant23, mutation_selection_balance_recessive23,
    noncompetitive_apparent_vmax23, nth_order_conc23, nth_order_half_life23, nuclear_timescale23,
    ocean_group_speed23, ocean_phase_speed23, ocean_wavelength23, ocean_wavenumber23,
    omori_cumulative23, omori_rate23, orifice_flow23, osmotic_pressure23,
    parallel_branching_fraction23, peak_base_width23, peclet_number23, pelleting_time23,
    photon_sphere_radius23, pipe_area23, pipe_period23, pipe_transit_time23, pipe_wall_shear23,
    pitot_velocity23, plasma_frequency23, plate_number_base_width23, plate_number_half_height23,
    plates_required23, poisson_event_probability23, poisson_from_vp_vs_ratio23,
    potential_temperature23, pump_head_from_power23, pump_power23, r0_from_rate_and_generation23,
    r_from_doubling_time23, rate_from_doubling_time23, rayleigh_wave_speed23, recombination_time23,
    rect_weir_flow23, residence_time23, resolution23, resolution_from_plates23, retention_factor23,
    retention_time23, reversible_b_conc23, reversible_equilibrium_fraction_b23,
    reversible_relaxation_rate23, reynolds_kinematic23, reynolds_number23, richardson_number23,
    rms_molecular_speed23, roche_limit_fluid23, roche_limit_rigid23, rossby_deformation_radius23,
    rossby_wave_phase_speed23, rotational_correlation_time23, rotational_diffusivity23,
    rouse_number23, rupture_duration23, salpeter_time23, scale_height23, schwarzschild_radius23,
    second_order_conc23, second_order_half_life23, second_order_k_from_two_points23,
    second_order_time_to_fraction23, sedimentation_coefficient_svedberg23, seepage_velocity23,
    seiche_period23, seismic_energy23, seismic_moment23, seismic_travel_time23,
    selection_allele_frequency23, selection_sweep_time23, selectivity23, settling_time23,
    shear_modulus_from_vs23, shields_parameter23, shoaling_amplitude_ratio23, simulate_seir23,
    simulate_sir23, sir_early_growth_rate23, sir_final_size23, sir_peak_prevalence23, sir_r0_23,
    sp_interval23, specific_energy23, stokes_einstein_diffusivity23, stokes_settling_velocity23,
    stress_drop23, symmetric_mass_ratio23, synchrotron_cooling_time23, tailing_factor23,
    tank_drain_time23, tank_head_after23, terminal_velocity_sphere23, tidal_disruption_radius23,
    time_to_rms_displacement23, torricelli_velocity23, transmissivity23,
    transmittance_from_absorbance23, tsunami_speed23, tsunami_travel_time23, turnover_frequency23,
    uncompetitive_apparent23, v_notch_weir_flow23, valve_closure_is_rapid23, van_deemter_h23,
    van_deemter_min_h23, van_deemter_optimum_velocity23, vant_hoff_k23, velocity_head23,
    venturi_flow23, vortex_shedding_freq23, vp_vs_ratio_from_poisson23, washout_time23,
    water_hammer_wave_speed23, wave_energy_density23, wave_power_per_crest23, wave_steepness23,
    youngs_modulus23, zero_order_conc23, zero_order_half_life23, ConsecutiveChain23,
    EpidemicSummary23, FlowRegime23, BOLTZMANN23, EARTH_RADIUS23, EARTH_ROTATION_RAD_S23,
    ELECTRON_MASS23, ELEMENTARY_CHARGE23, GAS_CONSTANT23, GRAVITATIONAL_CONSTANT23, HBAR23,
    JULIAN_YEAR_SECS23, MAX_ITEMS23, MAX_SIM_STEPS23, PROTON_MASS23, SOLAR_MASS23,
    SPEED_OF_LIGHT23, STANDARD_GRAVITY23, THOMSON_CROSS_SECTION23, VACUUM_PERMEABILITY23,
    VACUUM_PERMITTIVITY23,
};
