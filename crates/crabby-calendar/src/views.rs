//! View models for month / week / day / agenda. Pure layout data —
//! the GUI paints these, tests assert on them, and a future shell
//! widget can reuse them without the window code.

use crate::datetime::{Date, DateTime, Weekday};
use crate::model::{CalendarStore, Occurrence};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ViewKind {
    Month,
    Week,
    Day,
    Agenda,
    Year,
}

impl ViewKind {
    pub fn label(self) -> &'static str {
        match self {
            ViewKind::Month => "Month",
            ViewKind::Week => "Week",
            ViewKind::Day => "Day",
            ViewKind::Agenda => "Agenda",
            ViewKind::Year => "Year",
        }
    }
    pub const ALL: [ViewKind; 5] = [
        ViewKind::Month,
        ViewKind::Week,
        ViewKind::Day,
        ViewKind::Agenda,
        ViewKind::Year,
    ];
}

/// One cell of a month grid.
#[derive(Clone, Debug, PartialEq)]
pub struct DayCell {
    pub date: Date,
    pub in_month: bool,
    pub is_today: bool,
    pub is_selected: bool,
    /// Occurrences touching this day (all-day first, then by start).
    pub occurrences: Vec<Occurrence>,
}

impl DayCell {
    /// Chips a month cell can show before `+N more`.
    pub fn visible_chips(&self, max: usize) -> (&[Occurrence], usize) {
        if self.occurrences.len() <= max {
            (&self.occurrences, 0)
        } else {
            let shown = max.saturating_sub(1);
            (&self.occurrences[..shown], self.occurrences.len() - shown)
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MonthView {
    pub year: i32,
    pub month: u32,
    pub week_start: Weekday,
    /// Always 6 rows x 7 columns so the grid height never jumps
    /// between months (Windows Calendar behaviour).
    pub weeks: Vec<Vec<DayCell>>,
}

impl MonthView {
    pub fn title(&self) -> String {
        format!(
            "{} {}",
            crate::datetime::MONTH_NAMES[(self.month - 1) as usize],
            self.year
        )
    }
    pub fn range(&self) -> (Date, Date) {
        (self.weeks[0][0].date, self.weeks[5][6].date.add_days(1))
    }
}

pub fn month_view(
    store: &CalendarStore,
    year: i32,
    month: u32,
    week_start: Weekday,
    today: Date,
    selected: Date,
) -> MonthView {
    let first = Date::new(year, month, 1).expect("valid month");
    let grid_start = first.start_of_week(week_start);
    let occs = store.occurrences_between(
        DateTime::midnight(grid_start),
        DateTime::midnight(grid_start.add_days(42)),
    );
    let mut weeks = Vec::with_capacity(6);
    for w in 0..6 {
        let mut row = Vec::with_capacity(7);
        for d in 0..7 {
            let date = grid_start.add_days((w * 7 + d) as i64);
            row.push(DayCell {
                date,
                in_month: date.month == month && date.year == year,
                is_today: date == today,
                is_selected: date == selected,
                occurrences: occurrences_on_day(&occs, date),
            });
        }
        weeks.push(row);
    }
    MonthView {
        year,
        month,
        week_start,
        weeks,
    }
}

/// Occurrences touching a calendar day (multi-day events appear on
/// every day they span; an event ending exactly at midnight does not
/// appear on the end day).
pub fn occurrences_on_day(occs: &[Occurrence], date: Date) -> Vec<Occurrence> {
    let day_start = DateTime::midnight(date);
    let day_end = DateTime::midnight(date.add_days(1));
    occs.iter()
        .filter(|o| o.start < day_end && o.end > day_start)
        .cloned()
        .collect()
}

/// A timed block positioned in a day/week timeline, with overlap
/// columns assigned (side-by-side layout like Outlook/Windows).
#[derive(Clone, Debug, PartialEq)]
pub struct TimedBlock {
    pub occurrence: Occurrence,
    /// Minutes from midnight of the column day, clamped to the day.
    pub start_minute: i64,
    pub end_minute: i64,
    /// 0-based column within its overlap cluster.
    pub column: usize,
    /// Total columns in its overlap cluster.
    pub columns: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DayColumn {
    pub date: Date,
    pub is_today: bool,
    pub all_day: Vec<Occurrence>,
    pub blocks: Vec<TimedBlock>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WeekView {
    pub week_start: Weekday,
    pub days: Vec<DayColumn>, // 7
}

impl WeekView {
    pub fn title(&self) -> String {
        let (a, b) = (self.days[0].date, self.days[6].date);
        if a.month == b.month {
            format!("{} {} – {}, {}", a.month_name(), a.day, b.day, b.year)
        } else {
            format!(
                "{} {} – {} {}, {}",
                a.month_name(),
                a.day,
                b.month_name(),
                b.day,
                b.year
            )
        }
    }
}

pub fn week_view(
    store: &CalendarStore,
    anchor: Date,
    week_start: Weekday,
    today: Date,
) -> WeekView {
    let start = anchor.start_of_week(week_start);
    let occs = store.occurrences_between(
        DateTime::midnight(start),
        DateTime::midnight(start.add_days(7)),
    );
    WeekView {
        week_start,
        days: (0..7)
            .map(|i| day_column(&occs, start.add_days(i), today))
            .collect(),
    }
}

pub fn day_view(store: &CalendarStore, date: Date, today: Date) -> DayColumn {
    let occs = store.occurrences_between(
        DateTime::midnight(date),
        DateTime::midnight(date.add_days(1)),
    );
    day_column(&occs, date, today)
}

fn day_column(occs: &[Occurrence], date: Date, today: Date) -> DayColumn {
    let todays = occurrences_on_day(occs, date);
    let (all_day, timed): (Vec<_>, Vec<_>) = todays.into_iter().partition(|o| o.all_day);
    DayColumn {
        date,
        is_today: date == today,
        all_day,
        blocks: layout_blocks(timed, date),
    }
}

/// Assign overlap columns: sweep in start order, grouping blocks
/// whose intervals chain-overlap into a cluster; within a cluster
/// each block takes the first free column.
pub fn layout_blocks(timed: Vec<Occurrence>, date: Date) -> Vec<TimedBlock> {
    let day_start = DateTime::midnight(date);
    let mut blocks: Vec<TimedBlock> = timed
        .into_iter()
        .map(|o| {
            let start_minute = (day_start.seconds_until(o.start) / 60).clamp(0, 24 * 60);
            let mut end_minute = (day_start.seconds_until(o.end) / 60).clamp(0, 24 * 60);
            if end_minute <= start_minute {
                end_minute = (start_minute + 15).min(24 * 60);
            }
            TimedBlock {
                occurrence: o,
                start_minute,
                end_minute,
                column: 0,
                columns: 1,
            }
        })
        .collect();
    blocks.sort_by(|a, b| {
        a.start_minute
            .cmp(&b.start_minute)
            .then_with(|| b.end_minute.cmp(&a.end_minute))
            .then_with(|| a.occurrence.title.cmp(&b.occurrence.title))
    });

    let mut i = 0;
    while i < blocks.len() {
        // Find cluster [i, j): blocks chained by overlap.
        let mut j = i + 1;
        let mut cluster_end = blocks[i].end_minute;
        while j < blocks.len() && blocks[j].start_minute < cluster_end {
            cluster_end = cluster_end.max(blocks[j].end_minute);
            j += 1;
        }
        // Greedy column assignment inside the cluster.
        let mut column_ends: Vec<i64> = Vec::new();
        for b in &mut blocks[i..j] {
            let col = column_ends
                .iter()
                .position(|&end| end <= b.start_minute)
                .unwrap_or_else(|| {
                    column_ends.push(0);
                    column_ends.len() - 1
                });
            column_ends[col] = b.end_minute;
            b.column = col;
        }
        let columns = column_ends.len().max(1);
        for b in &mut blocks[i..j] {
            b.columns = columns;
        }
        i = j;
    }
    blocks
}

/// Agenda: occurrences grouped by day over a horizon, empty days
/// omitted.
#[derive(Clone, Debug, PartialEq)]
pub struct AgendaDay {
    pub date: Date,
    pub is_today: bool,
    pub occurrences: Vec<Occurrence>,
}

pub fn agenda_view(store: &CalendarStore, from: Date, days: i64, today: Date) -> Vec<AgendaDay> {
    let occs = store.occurrences_between(
        DateTime::midnight(from),
        DateTime::midnight(from.add_days(days)),
    );
    (0..days)
        .filter_map(|i| {
            let date = from.add_days(i);
            let occurrences = occurrences_on_day(&occs, date);
            if occurrences.is_empty() {
                None
            } else {
                Some(AgendaDay {
                    date,
                    is_today: date == today,
                    occurrences,
                })
            }
        })
        .collect()
}

/// One month inside the year view: a 6x7 day grid with per-day
/// occurrence counts (the year view shows density, not chips).
#[derive(Clone, Debug, PartialEq)]
pub struct YearMonth {
    pub month: u32,
    /// 42 cells, week_start-aligned, like the month grid.
    pub cells: Vec<YearDay>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct YearDay {
    pub date: Date,
    pub in_month: bool,
    pub is_today: bool,
    pub is_selected: bool,
    pub event_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct YearView {
    pub year: i32,
    pub months: Vec<YearMonth>, // 12
}

pub fn year_view(
    store: &CalendarStore,
    year: i32,
    week_start: Weekday,
    today: Date,
    selected: Date,
) -> YearView {
    // One expansion for the whole year (plus grid spill), then
    // count per day. Recurrence expansion is window-bounded, so
    // this stays proportional to occurrences in the year.
    let jan1 = Date::new(year, 1, 1).expect("valid year");
    let start = jan1.start_of_week(week_start).add_days(-7);
    let occs = store.occurrences_between(
        DateTime::midnight(start),
        DateTime::midnight(Date::new(year + 1, 1, 15).expect("valid year")),
    );
    let months = (1..=12u32)
        .map(|month| {
            let first = Date::new(year, month, 1).expect("valid month");
            let grid_start = first.start_of_week(week_start);
            let cells = (0..42)
                .map(|i| {
                    let date = grid_start.add_days(i);
                    YearDay {
                        date,
                        in_month: date.month == month && date.year == year,
                        is_today: date == today,
                        is_selected: date == selected,
                        event_count: occurrences_on_day(&occs, date).len(),
                    }
                })
                .collect();
            YearMonth { month, cells }
        })
        .collect();
    YearView { year, months }
}

/// Leap-24 timeline drag move/resize planning. Pure: the
/// GUI converts pointer position to (date, minute of day)
/// and this decides the honest result. Snapping is 15
/// minutes; results clamp to the visible day window so a
/// drop never silently lands outside what the user saw.
/// Recurring occurrences and all-day events are refused
/// by the GUI by name (the editor owns series/exception
/// semantics); this planner only moves plain timed events.
pub const DRAG_SNAP_MINUTES: i64 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DragMode {
    Move,
    ResizeEnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DragPlan {
    pub start: DateTime,
    pub end: DateTime,
}

pub fn snap_drag_minutes(minute: i64) -> i64 {
    ((minute + DRAG_SNAP_MINUTES / 2) / DRAG_SNAP_MINUTES) * DRAG_SNAP_MINUTES
}

/// Plan a drag drop. `target_minute` is minutes from
/// midnight of `target_date` for Move (the desired new
/// start), or of the original start date for ResizeEnd
/// (the desired new end). `window_start`/`window_end` are
/// the visible day bounds in minutes from midnight.
pub fn plan_drag(
    orig_start: DateTime,
    orig_end: DateTime,
    mode: DragMode,
    target_date: Date,
    target_minute: i64,
    window_start: i64,
    window_end: i64,
) -> DragPlan {
    let duration = (orig_end.epoch_seconds_as_utc() - orig_start.epoch_seconds_as_utc()) / 60;
    match mode {
        DragMode::Move => {
            let latest_start = (window_end - duration).max(window_start);
            let minute = snap_drag_minutes(target_minute).clamp(window_start, latest_start);
            let start = DateTime::at(
                target_date,
                (minute / 60).clamp(0, 23) as u32,
                (minute % 60) as u32,
            );
            DragPlan {
                start,
                end: start.add_minutes(duration),
            }
        }
        DragMode::ResizeEnd => {
            let start_minute = orig_start.time.minutes_since_midnight();
            let minute = snap_drag_minutes(target_minute)
                .clamp(start_minute + DRAG_SNAP_MINUTES, window_end);
            DragPlan {
                start: orig_start,
                end: DateTime::at(
                    orig_start.date,
                    (minute / 60).clamp(0, 23) as u32,
                    (minute % 60) as u32,
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Calendar, Event, Frequency, RecurrenceRule};

    fn d(y: i32, m: u32, day: u32) -> Date {
        Date::new(y, m, day).unwrap()
    }

    fn demo_store() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        store.add_event(Event::new(
            "a",
            "work",
            "Standup",
            DateTime::at(d(2026, 12, 14), 9, 30),
            DateTime::at(d(2026, 12, 14), 9, 45),
        ));
        let mut weekly = Event::new(
            "b",
            "work",
            "Review",
            DateTime::at(d(2026, 12, 15), 10, 0),
            DateTime::at(d(2026, 12, 15), 11, 0),
        );
        weekly.recurrence = Some(RecurrenceRule::new(Frequency::Weekly));
        store.add_event(weekly);
        store.add_event(Event::all_day("c", "work", "Holiday", d(2026, 12, 25), 1));
        store
    }

    #[test]
    fn month_grid_shape_and_cells() {
        let store = demo_store();
        let mv = month_view(
            &store,
            2026,
            12,
            Weekday::Mon,
            d(2026, 12, 15),
            d(2026, 12, 15),
        );
        assert_eq!(mv.weeks.len(), 6);
        assert!(mv.weeks.iter().all(|w| w.len() == 7));
        // Dec 1 2026 is a Tuesday, so a Monday-start grid begins Nov 30.
        assert_eq!(mv.weeks[0][0].date.iso(), "2026-11-30");
        assert!(!mv.weeks[0][0].in_month);
        assert_eq!(mv.title(), "December 2026");
        let cell15 = mv
            .weeks
            .iter()
            .flatten()
            .find(|c| c.date == d(2026, 12, 15))
            .unwrap();
        assert!(cell15.is_today && cell15.is_selected);
        assert_eq!(cell15.occurrences.len(), 1);
        assert_eq!(cell15.occurrences[0].title, "Review");
        // Weekly recurrence lands on Dec 22 and 29 too.
        for day in [22, 29] {
            let cell = mv
                .weeks
                .iter()
                .flatten()
                .find(|c| c.date == d(2026, 12, day))
                .unwrap();
            assert_eq!(cell.occurrences.len(), 1, "Dec {day}");
        }
        let cell25 = mv
            .weeks
            .iter()
            .flatten()
            .find(|c| c.date == d(2026, 12, 25))
            .unwrap();
        assert_eq!(cell25.occurrences[0].title, "Holiday");
        assert!(cell25.occurrences[0].all_day);
    }

    #[test]
    fn week_and_day_columns_with_overlap_layout() {
        let mut store = demo_store();
        // Overlapping pair on Dec 15: 10:00-11:00 Review + 10:30-11:30 Call.
        store.add_event(Event::new(
            "x",
            "work",
            "Call",
            DateTime::at(d(2026, 12, 15), 10, 30),
            DateTime::at(d(2026, 12, 15), 11, 30),
        ));
        store.add_event(Event::new(
            "y",
            "work",
            "Lunch",
            DateTime::at(d(2026, 12, 15), 12, 0),
            DateTime::at(d(2026, 12, 15), 13, 0),
        ));
        let wv = week_view(&store, d(2026, 12, 15), Weekday::Mon, d(2026, 12, 15));
        assert_eq!(wv.days.len(), 7);
        assert_eq!(wv.days[0].date.iso(), "2026-12-14");
        assert_eq!(wv.title(), "December 14 – 20, 2026");
        let tue = &wv.days[1];
        assert!(tue.is_today);
        assert_eq!(tue.blocks.len(), 3);
        let review = tue
            .blocks
            .iter()
            .find(|b| b.occurrence.title == "Review")
            .unwrap();
        let call = tue
            .blocks
            .iter()
            .find(|b| b.occurrence.title == "Call")
            .unwrap();
        let lunch = tue
            .blocks
            .iter()
            .find(|b| b.occurrence.title == "Lunch")
            .unwrap();
        assert_eq!(review.columns, 2);
        assert_eq!(call.columns, 2);
        assert_ne!(review.column, call.column);
        assert_eq!(lunch.columns, 1);
        assert_eq!(review.start_minute, 600);

        let dv = day_view(&store, d(2026, 12, 25), d(2026, 12, 15));
        assert_eq!(dv.all_day.len(), 1);
        assert!(dv.blocks.is_empty());
    }

    #[test]
    fn agenda_groups_and_skips_empty() {
        let store = demo_store();
        let agenda = agenda_view(&store, d(2026, 12, 14), 14, d(2026, 12, 15));
        let dates: Vec<String> = agenda.iter().map(|a| a.date.iso()).collect();
        assert_eq!(
            dates,
            vec!["2026-12-14", "2026-12-15", "2026-12-22", "2026-12-25"]
        );
        assert!(agenda[1].is_today);
    }

    #[test]
    fn chip_overflow() {
        let mut cell = DayCell {
            date: d(2026, 12, 15),
            in_month: true,
            is_today: false,
            is_selected: false,
            occurrences: Vec::new(),
        };
        for i in 0..5 {
            cell.occurrences.push(Occurrence {
                event_id: i.to_string(),
                calendar_id: "c".into(),
                title: format!("E{i}"),
                location: String::new(),
                start: DateTime::at(d(2026, 12, 15), 9 + i, 0),
                end: DateTime::at(d(2026, 12, 15), 10 + i, 0),
                all_day: false,
                is_recurring: false,
                status: crate::model::EventStatus::Confirmed,
            });
        }
        let (shown, more) = cell.visible_chips(3);
        assert_eq!(shown.len(), 2);
        assert_eq!(more, 3);
        let (shown, more) = cell.visible_chips(5);
        assert_eq!((shown.len(), more), (5, 0));
    }
    #[test]
    fn year_view_counts_events_per_day() {
        let store = demo_store();
        let view = year_view(&store, 2026, Weekday::Mon, d(2026, 12, 16), d(2026, 12, 16));
        assert_eq!(view.months.len(), 12);
        assert!(view.months.iter().all(|m| m.cells.len() == 42));
        let dec = &view.months[11];
        let cell = dec
            .cells
            .iter()
            .find(|c| c.date == d(2026, 12, 14))
            .unwrap();
        assert!(cell.in_month);
        assert!(cell.event_count >= 1, "standup day counted");
        let today = dec
            .cells
            .iter()
            .find(|c| c.date == d(2026, 12, 16))
            .unwrap();
        assert!(today.is_today && today.is_selected);
    }

    #[test]
    fn drag_move_snaps_preserves_duration_and_changes_day() {
        let start = DateTime::at(d(2026, 12, 16), 9, 0);
        let end = DateTime::at(d(2026, 12, 16), 10, 30);
        let plan = plan_drag(
            start,
            end,
            DragMode::Move,
            d(2026, 12, 17),
            13 * 60 + 7,
            360,
            1320,
        );
        assert_eq!(plan.start, DateTime::at(d(2026, 12, 17), 13, 0));
        assert_eq!(plan.end, DateTime::at(d(2026, 12, 17), 14, 30));
    }

    #[test]
    fn drag_move_clamps_to_visible_window() {
        let start = DateTime::at(d(2026, 12, 16), 9, 0);
        let end = DateTime::at(d(2026, 12, 16), 10, 0);
        let early = plan_drag(start, end, DragMode::Move, d(2026, 12, 16), 0, 360, 1320);
        assert_eq!(early.start, DateTime::at(d(2026, 12, 16), 6, 0));
        let late = plan_drag(
            start,
            end,
            DragMode::Move,
            d(2026, 12, 16),
            23 * 60,
            360,
            1320,
        );
        assert_eq!(late.start, DateTime::at(d(2026, 12, 16), 21, 0));
        assert_eq!(late.end, DateTime::at(d(2026, 12, 16), 22, 0));
    }

    #[test]
    fn drag_resize_snaps_and_keeps_minimum() {
        let start = DateTime::at(d(2026, 12, 16), 9, 0);
        let end = DateTime::at(d(2026, 12, 16), 10, 0);
        let plan = plan_drag(
            start,
            end,
            DragMode::ResizeEnd,
            d(2026, 12, 16),
            11 * 60 + 8,
            360,
            1320,
        );
        assert_eq!(plan.start, start);
        assert_eq!(plan.end, DateTime::at(d(2026, 12, 16), 11, 15));
        let tiny = plan_drag(
            start,
            end,
            DragMode::ResizeEnd,
            d(2026, 12, 16),
            9 * 60,
            360,
            1320,
        );
        assert_eq!(tiny.end, DateTime::at(d(2026, 12, 16), 9, 15));
        let huge = plan_drag(
            start,
            end,
            DragMode::ResizeEnd,
            d(2026, 12, 16),
            23 * 60 + 59,
            360,
            1320,
        );
        assert_eq!(huge.end, DateTime::at(d(2026, 12, 16), 22, 0));
    }
}
