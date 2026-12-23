//! Proof/depth round 24: hostile and false-ready corpus
//! beyond rounds 1-23, starting from proof23's recorded
//! candidates (TempoMap17::valid clone-before-cap,
//! crossdate19 inf statistic, julian_period_year20
//! out-of-period years, pert_completion_prob18 forged fit,
//! dft_power18 subnormal dt, gtfs_departures19
//! active_trips/stop_id bounds, Cosmology21::omega_k21 /
//! low_data_rate_optimise21 infallible forged readings,
//! timing_mask_check15 inf margin, BMCA reserved-value
//! datasets, format_posix_tz sanitise-vs-refuse,
//! tz_write_zone_from_parsed unbounded clone) plus the
//! adjacent unchecked-quotient cluster in leap21's
//! embedded-timing section.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix (guards
//! that already passed are marked as such).

#[cfg(test)]
mod tests {
    use crate::planner::CivilDate;

    fn date(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    // ---- TempoMap17: valid() cloned the event vec before
    // ---- the cap check, so a forged oversized map paid an
    // ---- unbounded clone to be told it was invalid; and
    // ---- midi_note_ticks17 accepted SMPTE-division PPQ
    // ---- values (high bit set) that TempoMap17::new
    // ---- refuses. tick_to_secs also had no upper bound
    // ---- while secs_to_tick caps at 1e12 s.

    #[test]
    fn proof24_tempo_map_valid_cap_and_smpte_ppq() {
        use crate::leap17::{midi_note_ticks17, TempoEvent17, TempoMap17, MAX_TEMPO_EVENTS17};
        // Guard: an oversized forged map is invalid (this
        // already held; the fix is that valid() must reach
        // that answer without cloning the vec first).
        let forged = TempoMap17 {
            ppq: 480,
            events: (0..=MAX_TEMPO_EVENTS17 as u64)
                .map(|tick| TempoEvent17 {
                    tick,
                    us_per_quarter: 500_000,
                })
                .collect(),
        };
        assert!(!forged.valid());
        assert_eq!(forged.tick_to_secs(0), None);
        // SMPTE division (high bit set) is not a PPQ.
        assert_eq!(midi_note_ticks17(0x8000 | 480, 4, 0, false), None);
        assert_eq!(midi_note_ticks17(0x8000, 4, 0, false), None);
        assert_eq!(midi_note_ticks17(480, 4, 0, false), Some(480));
        // tick_to_secs refuses results past the secs_to_tick
        // domain instead of returning a finite-but-absurd
        // 1e26 s that cannot round-trip.
        let map = TempoMap17::new(
            1,
            vec![TempoEvent17 {
                tick: 0,
                us_per_quarter: 16_777_215,
            }],
        )
        .unwrap();
        assert_eq!(map.tick_to_secs(u64::MAX), None);
        assert_eq!(map.tick_to_secs(1_000_000), Some(16_777_215.0));
    }

    // ---- crossdate19: a perfect correlation produced
    // ---- t = +inf (or -inf), a non-finite statistic in a
    // ---- Some tuple. Established tests pin a perfect
    // ---- match succeeding, so t clamps finite instead of
    // ---- refusing.

    #[test]
    fn proof24_crossdate_perfect_correlation_finite_t() {
        use crate::leap19::crossdate19;
        let master: Vec<f64> = (0..20).map(|i| 1.0 + (i % 7) as f64 * 0.3).collect();
        // Identical series: r = 1 exactly at lag 0, with a
        // finite (clamped) t.
        let (lag, r, t, _) = crossdate19(&master, &master, 5, 10).unwrap();
        assert_eq!((lag, r), (0, 1.0));
        assert!(t.is_finite() && t > 1.0e6, "t={t}");
        // Perfectly anti-correlated: r = -1, finite t.
        let flipped: Vec<f64> = master.iter().map(|v| 10.0 - v).collect();
        let (_, r, t, _) = crossdate19(&master, &flipped, 0, 10).unwrap();
        assert_eq!(r, -1.0);
        assert!(t.is_finite() && t < -1.0e6, "t={t}");
        // Guard: a strong but imperfect match still reports
        // a finite t.
        let mut noisy = master.clone();
        noisy[3] += 0.05;
        noisy[11] -= 0.04;
        let (_, r, t, _) = crossdate19(&master, &noisy, 5, 10).unwrap();
        assert!(r < 1.0 && t.is_finite() && t > 3.5, "r={r} t={t}");
    }

    // ---- julian_period_year20 returned years outside the
    // ---- 7,980-year period (JP 0, negative, > 7980) that
    // ---- dionysian_cycles20 then refuses.

    #[test]
    fn proof24_julian_period_year_stays_in_period() {
        use crate::leap20::{dionysian_cycles20, julian_period_year20};
        // Guards: the period boundaries themselves.
        assert_eq!(julian_period_year20(-4712), Some(1));
        assert_eq!(julian_period_year20(2026), Some(6739));
        assert_eq!(julian_period_year20(3267), Some(7980));
        for year in [-4713, 3268, -100_000, 100_000] {
            assert_eq!(julian_period_year20(year), None, "year {year}");
        }
        // Every accepted year feeds the cycle decomposition.
        for year in [-4712, 0, 2026, 3267] {
            let jp = julian_period_year20(year).unwrap();
            assert!(dionysian_cycles20(jp).is_some());
        }
    }

    // ---- pert_completion_prob18 / pert_deadline_for_prob18
    // ---- trusted forged PertResult18 scalars: negative or
    // ---- impossible durations, variance/std_dev that
    // ---- disagree, oversized schedules, duplicated
    // ---- critical-path ids. A deterministic (std_dev = 0)
    // ---- project also had no deadline-for-probability.

    fn pert_result(
        expected_duration: f64,
        variance: f64,
        std_dev: f64,
    ) -> crate::leap18::PertResult18 {
        crate::leap18::PertResult18 {
            expected_duration,
            variance,
            std_dev,
            critical_path: Vec::new(),
            schedule: Vec::new(),
        }
    }

    #[test]
    fn proof24_pert_forged_result_refuses() {
        use crate::leap18::{pert_analyse18, pert_completion_prob18, PertSchedule18, PertTask18};
        // Guard: a real analysis and the established
        // scalar-only fixture shape (proof12) still work.
        let real = pert_analyse18(&[PertTask18 {
            id: 1,
            predecessors: vec![],
            optimistic: 8.0,
            most_likely: 10.0,
            pessimistic: 12.0,
        }])
        .unwrap();
        assert!(pert_completion_prob18(&real, 10.0).is_some());
        assert_eq!(
            pert_completion_prob18(&pert_result(0.0, 1.0, 1.0), 100.0),
            Some(1.0)
        );
        for forged in [
            pert_result(-10.0, 1.0, 1.0),         // negative duration
            pert_result(1.0e15, 1.0, 1.0),        // beyond any network
            pert_result(10.0, -1.0, 1.0),         // negative variance
            pert_result(10.0, f64::NAN, 1.0),     // NaN variance
            pert_result(10.0, 4.0, 1.0),          // std != sqrt(variance)
            pert_result(10.0, 1.0, 1.0e12),       // std beyond any network
            pert_result(f64::INFINITY, 1.0, 1.0), // infinite duration
        ] {
            assert_eq!(
                pert_completion_prob18(&forged, 10.0),
                None,
                "forged {forged:?}"
            );
        }
        // Oversized schedule and duplicated critical path.
        let mut big = pert_result(10.0, 1.0, 1.0);
        big.schedule = (0..=1024u32)
            .map(|id| PertSchedule18 {
                id,
                expected: 1.0,
                variance: 0.0,
                earliest_start: 0.0,
                earliest_finish: 1.0,
                latest_start: 0.0,
                latest_finish: 1.0,
                slack: 0.0,
                critical: false,
            })
            .collect();
        assert_eq!(pert_completion_prob18(&big, 10.0), None);
        let mut dup_path = pert_result(10.0, 1.0, 1.0);
        dup_path.critical_path = vec![1, 1];
        assert_eq!(pert_completion_prob18(&dup_path, 10.0), None);
        // A schedule entry whose finish precedes its start.
        let mut inverted = pert_result(10.0, 1.0, 1.0);
        inverted.schedule = vec![PertSchedule18 {
            id: 1,
            expected: 1.0,
            variance: 0.0,
            earliest_start: 5.0,
            earliest_finish: 1.0,
            latest_start: 5.0,
            latest_finish: 6.0,
            slack: 0.0,
            critical: true,
        }];
        assert_eq!(pert_completion_prob18(&inverted, 10.0), None);
    }

    #[test]
    fn proof24_pert_deadline_deterministic_and_forged() {
        use crate::leap18::pert_deadline_for_prob18;
        // Deterministic project: every probability deadline
        // is the expected duration itself.
        assert_eq!(
            pert_deadline_for_prob18(&pert_result(10.0, 0.0, 0.0), 0.5),
            Some(10.0)
        );
        assert_eq!(
            pert_deadline_for_prob18(&pert_result(10.0, 0.0, 0.0), 0.99),
            Some(10.0)
        );
        // Forged scalars refuse here too.
        assert_eq!(
            pert_deadline_for_prob18(&pert_result(-10.0, 1.0, 1.0), 0.5),
            None
        );
        assert_eq!(
            pert_deadline_for_prob18(&pert_result(10.0, 4.0, 1.0), 0.5),
            None
        );
        // Guard: the ordinary inverse still works.
        let deadline = pert_deadline_for_prob18(&pert_result(10.0, 1.0, 1.0), 0.5).unwrap();
        assert!((deadline - 10.0).abs() < 1e-6, "{deadline}");
    }

    // ---- dft_power18: a subnormal / minimum-positive dt
    // ---- overflowed every bin frequency to +inf.

    #[test]
    fn proof24_dft_power_tiny_dt_refuses() {
        use crate::leap18::dft_power18;
        let values = [0.0, 1.0, 0.0, -1.0, 0.0, 1.0, 0.0, -1.0];
        assert_eq!(dft_power18(&values, 5e-324), None);
        // Guard: minimum-positive dt still yields finite
        // (if absurd) bin frequencies, so it computes.
        let tiny = dft_power18(&values, f64::MIN_POSITIVE).unwrap();
        assert!(tiny.iter().all(|(f, p)| f.is_finite() && p.is_finite()));
        // Guard: an ordinary dt still spectra.
        let spectrum = dft_power18(&values, 0.5).unwrap();
        assert!(spectrum.iter().all(|(f, p)| f.is_finite() && p.is_finite()));
    }

    // ---- GTFS departures: the query ids themselves were
    // ---- never clean-checked (proof23 cleaned the parser
    // ---- and frequencies), duplicate active trips were
    // ---- silently deduplicated, and forged rows that did
    // ---- not match the query were silently ignored.

    fn stop_time(
        trip: &str,
        arrival: i64,
        departure: i64,
        stop: &str,
        sequence: u32,
    ) -> crate::leap19::GtfsStopTime19 {
        crate::leap19::GtfsStopTime19 {
            trip_id: trip.to_string(),
            arrival_secs: arrival,
            departure_secs: departure,
            stop_id: stop.to_string(),
            sequence,
        }
    }

    #[test]
    fn proof24_gtfs_departures_query_ids_clean() {
        use crate::leap19::gtfs_departures19;
        let rows = [stop_time("T1", 3600, 3600, "S1", 1)];
        // Guard: the clean query works.
        assert_eq!(
            gtfs_departures19(&rows, &["T1"], "S1"),
            Some(vec![(3600, "T1".to_string())])
        );
        for (active, stop) in [
            (vec!["T1"], ""),
            (vec!["T1"], " S1"),
            (vec!["T1"], "S1 "),
            (vec![""], "S1"),
            (vec![" T1"], "S1"),
            (vec!["T1", "T1"], "S1"), // duplicate active trip
        ] {
            assert_eq!(
                gtfs_departures19(&rows, &active, stop),
                None,
                "active {active:?} stop {stop:?}"
            );
        }
        let long = "x".repeat(129);
        assert_eq!(gtfs_departures19(&rows, &["T1"], &long), None);
        assert_eq!(gtfs_departures19(&rows, &[&long], "S1"), None);
        // A dirty row id that matches a dirty query exactly
        // is still a corrupt feed, not a departure.
        let dirty = [stop_time(" T1", 3600, 3600, " S1", 1)];
        assert_eq!(gtfs_departures19(&dirty, &[" T1"], " S1"), None);
    }

    #[test]
    fn proof24_gtfs_departures_all_rows_validated() {
        use crate::leap19::gtfs_departures19;
        let good = stop_time("T1", 3600, 3600, "S1", 1);
        // Non-matching forged rows refuse the whole board:
        // inverted times, dirty ids, out-of-range times.
        for forged in [
            stop_time("T2", 7200, 3600, "S2", 1),
            stop_time(" T2", 3600, 3600, "S2", 1),
            stop_time("T2", 3600, 3600, "S2 ", 1),
            stop_time("T2", 0, i64::MAX, "S2", 1),
        ] {
            assert_eq!(
                gtfs_departures19(&[good.clone(), forged], &["T1"], "S1"),
                None
            );
        }
        // Duplicate (trip, sequence) primary key.
        assert_eq!(
            gtfs_departures19(&[good.clone(), good.clone()], &["T1"], "S1"),
            None
        );
        // Guard: distinct sequences of one trip at one stop
        // (a loop route) still board twice.
        let loop_route = [good.clone(), stop_time("T1", 7200, 7200, "S1", 5)];
        assert_eq!(
            gtfs_departures19(&loop_route, &["T1"], "S1").map(|d| d.len()),
            Some(2)
        );
    }

    #[test]
    fn proof24_gtfs_service_and_trip_ids_clean() {
        use crate::leap19::{
            gtfs_active_services19, gtfs_service_active19, gtfs_trip_summary19, GtfsCalendar19,
        };
        let calendar = |id: &str| GtfsCalendar19 {
            service_id: id.to_string(),
            weekdays: [true; 7],
            start: date(2024, 1, 1),
            end: date(2024, 12, 31),
        };
        // Guard.
        assert_eq!(
            gtfs_service_active19(&[calendar("WK")], &[], "WK", date(2024, 6, 3)),
            Some(true)
        );
        // Dirty query id, and a dirty non-matching row
        // alongside a clean matching one.
        assert_eq!(
            gtfs_service_active19(&[calendar("WK")], &[], " WK", date(2024, 6, 3)),
            None
        );
        assert_eq!(
            gtfs_service_active19(
                &[calendar("WK"), calendar(" WE")],
                &[],
                "WK",
                date(2024, 6, 3)
            ),
            None
        );
        // active_services echoed dirty ids back as running.
        assert_eq!(
            gtfs_active_services19(&[calendar(" WK")], &[], date(2024, 6, 3)),
            None
        );
        // Trip summary: dirty query matching a dirty row,
        // and a forged non-matching row.
        let rows = [stop_time("T1", 3600, 3600, "S1", 1)];
        assert!(gtfs_trip_summary19(&rows, "T1").is_some());
        let dirty = [stop_time(" T1", 3600, 3600, "S1", 1)];
        assert_eq!(gtfs_trip_summary19(&dirty, " T1"), None);
        let mut mixed = rows.to_vec();
        mixed.push(stop_time("T2", 7200, 3600, "S2", 1));
        assert_eq!(gtfs_trip_summary19(&mixed, "T1"), None);
    }

    // ---- Cosmology21::omega_k21 is infallible: forged
    // ---- density parameters read as a plausible curvature
    // ---- (or -inf) instead of an unmistakable sentinel.

    #[test]
    fn proof24_cosmology_omega_k_forged_is_nan() {
        use crate::leap21::Cosmology21;
        // Guards: real parameters keep their curvature,
        // including a finite out-of-valid-range sum.
        assert!(Cosmology21::planck21().omega_k21().abs() < 1e-12);
        let closed = Cosmology21 {
            h0_km_s_mpc: 70.0,
            omega_m: 2.0,
            omega_lambda: 2.0,
            omega_r: 0.0,
        };
        assert_eq!(closed.omega_k21(), -3.0);
        assert!(!closed.valid21());
        for forged in [
            Cosmology21 {
                omega_m: f64::INFINITY,
                ..Cosmology21::planck21()
            },
            Cosmology21 {
                omega_lambda: f64::NAN,
                ..Cosmology21::planck21()
            },
            Cosmology21 {
                omega_m: -1.0,
                ..Cosmology21::planck21()
            },
            Cosmology21 {
                omega_r: 5.0,
                ..Cosmology21::planck21()
            },
        ] {
            assert!(forged.omega_k21().is_nan(), "forged {forged:?}");
            assert!(!forged.valid21());
        }
    }

    // ---- LoraConfig21::low_data_rate_optimise21 divided
    // ---- by the bandwidth: at minimum-positive bandwidth
    // ---- the symbol time overflowed, symbol_ms21 refused,
    // ---- and the optimisation read false for the slowest
    // ---- possible symbol.

    #[test]
    fn proof24_lora_low_data_rate_tiny_bandwidth() {
        use crate::leap21::LoraConfig21;
        let config = |sf: u32, bw: f64| LoraConfig21 {
            spreading_factor: sf,
            bandwidth_hz: bw,
            coding_rate_index: 1,
            preamble_symbols: 8,
            explicit_header: true,
            crc: true,
        };
        // Guards: the Semtech rule at ordinary bandwidths.
        assert!(!config(7, 125_000.0).low_data_rate_optimise21());
        assert!(config(12, 125_000.0).low_data_rate_optimise21());
        // A symbol lasting ~1e311 ms is over the 16 ms
        // threshold however the division is arranged.
        let tiny = config(12, f64::MIN_POSITIVE);
        assert_eq!(tiny.symbol_ms21(), None);
        assert!(tiny.low_data_rate_optimise21());
        assert!(config(6, f64::MIN_POSITIVE).low_data_rate_optimise21());
        // Payload symbols use the same DE bit as SF12/125k.
        assert_eq!(
            tiny.payload_symbols21(10),
            config(12, 125_000.0).payload_symbols21(10)
        );
    }

    // ---- leap21 embedded-timing quotients: minimum-positive
    // ---- denominators overflowed to Some(inf) (and the
    // ---- duty-cycle message rate to a false Some(0)).

    #[test]
    fn proof24_embedded_quotients_never_infinite() {
        use crate::leap21::{
            audio_buffer_latency_ms21, baud_error_ppm21, can_bus_load21,
            duty_cycle_messages_per_hour21, duty_cycle_min_interval_ms21, i2c_max_pullup_ohms21,
            i2c_transfer_secs21, pwm_resolution_bits21, resampled_frames21, secs_per_sample_slip21,
            spi_transfer_secs21, I2cMode21,
        };
        let tiny = f64::MIN_POSITIVE;
        assert_eq!(baud_error_ppm21(1.0e9, tiny), None);
        assert_eq!(i2c_transfer_secs21(tiny, 1, 1, 2.0), None);
        assert_eq!(i2c_max_pullup_ohms21(I2cMode21::Standard, tiny), None);
        assert_eq!(spi_transfer_secs21(tiny, 1, 0.0), None);
        assert_eq!(can_bus_load21(47, 1.0e9, tiny), None);
        assert_eq!(duty_cycle_min_interval_ms21(1.0e9, tiny), None);
        assert_eq!(duty_cycle_messages_per_hour21(1.0e9, tiny), None);
        assert_eq!(audio_buffer_latency_ms21(1_000_000_000, tiny), None);
        assert_eq!(secs_per_sample_slip21(tiny, tiny), None);
        assert_eq!(resampled_frames21(1_000_000_000_000, tiny, 10.0e6), None);
        assert_eq!(pwm_resolution_bits21(1.0e12, tiny), None);
        // Guards: ordinary values still compute.
        assert!(baud_error_ppm21(115_200.0, 115_200.0).is_some());
        assert!(spi_transfer_secs21(1.0e6, 100, 0.0).is_some());
        assert!(duty_cycle_min_interval_ms21(41.216, 0.01).is_some());
        assert!(pwm_resolution_bits21(72.0e6, 20_000.0).is_some());
    }

    // ---- timing_mask_check15: an all-zero MTIE series
    // ---- reported worst_margin_ratio = +inf.

    #[test]
    fn proof24_timing_mask_zero_mtie_refuses_inf_margin() {
        use crate::leap15::{timing_mask_check15, MaskPoint15, MtiePoint15};
        let mask = [MaskPoint15 {
            tau_secs: 1.0,
            max_ns: 100.0,
        }];
        let zero = [MtiePoint15 {
            tau_secs: 1.0,
            tau_samples: 1,
            mtie_ns: 0.0,
        }];
        assert_eq!(timing_mask_check15(&zero, &mask), None);
        // Subnormal MTIE against a huge mask overflows the
        // ratio the same way.
        let huge_mask = [MaskPoint15 {
            tau_secs: 1.0,
            max_ns: 1.0e15,
        }];
        let subnormal = [MtiePoint15 {
            tau_secs: 1.0,
            tau_samples: 1,
            mtie_ns: 5e-324,
        }];
        assert_eq!(timing_mask_check15(&subnormal, &huge_mask), None);
        // Guard: a zero point beside a measured point keeps
        // the honest finite worst margin.
        let mixed = [
            zero[0],
            MtiePoint15 {
                tau_secs: 1.0,
                tau_samples: 1,
                mtie_ns: 50.0,
            },
        ];
        let check = timing_mask_check15(&mixed, &mask).unwrap();
        assert!(check.pass && (check.worst_margin_ratio - 2.0).abs() < 1e-12);
    }

    // ---- BMCA reserved values: a reserved clockClass (0,
    // ---- 249, ...) or clockAccuracy (0x00) sorted *better*
    // ---- than every real dataset and won bmca_best; a
    // ---- class-255 clock ("must not be master") could be
    // ---- elected best master.

    fn bmca(priority1: u8, class: u8, identity: u8) -> crate::leap15::BmcaDataset {
        crate::leap15::BmcaDataset {
            priority1,
            clock_class: class,
            clock_accuracy: 0x21,
            offset_scaled_log_variance: 0x4E5D,
            priority2: 128,
            clock_identity: [identity; 8],
            steps_removed: 0,
            sender_identity: [identity; 8],
            sender_port: 1,
        }
    }

    #[test]
    fn proof24_bmca_reserved_datasets_refuse() {
        use crate::leap15::bmca_best;
        let gps = bmca(128, 6, 9);
        // Guards: ordinary election, slave-only class 248
        // still competes on priority1 (established model),
        // unknown accuracy 0xFE is a real value.
        assert_eq!(bmca_best(&[bmca(128, 52, 1), gps]), Some(1));
        assert_eq!(bmca_best(&[gps, bmca(64, 248, 2)]), Some(1));
        let mut unknown_accuracy = bmca(128, 6, 3);
        unknown_accuracy.clock_accuracy = 0xFE;
        assert_eq!(bmca_best(&[unknown_accuracy]), Some(0));
        for reserved in [
            bmca(0, 0, 1),
            bmca(0, 1, 1),
            bmca(0, 249, 1),
            bmca(0, 254, 1),
            {
                let mut d = bmca(0, 6, 1);
                d.clock_accuracy = 0x00;
                d
            },
            {
                let mut d = bmca(0, 6, 1);
                d.clock_accuracy = 0xFF;
                d
            },
            {
                let mut d = bmca(0, 6, 1);
                d.sender_port = 0;
                d
            },
        ] {
            assert_eq!(bmca_best(&[reserved, gps]), None, "reserved {reserved:?}");
        }
        // Class 255 must not be master: ineligible, so a
        // real candidate wins and a lone 255 elects nobody.
        assert_eq!(bmca_best(&[bmca(0, 255, 1), gps]), Some(1));
        assert_eq!(bmca_best(&[bmca(0, 255, 1)]), None);
    }

    #[test]
    fn proof24_ptp_state_reserved_datasets_refuse() {
        use crate::leap15::{ptp_state_recommendation, PtpPortState15};
        let capable = bmca(128, 6, 3);
        let slave_only = bmca(128, 248, 1);
        let master = bmca(128, 6, 2);
        // Guards: the established recommendations.
        assert_eq!(
            ptp_state_recommendation(&slave_only, Some(&master), 1.0, 6.0),
            Some(PtpPortState15::Slave)
        );
        assert_eq!(
            ptp_state_recommendation(&capable, None, 0.0, 6.0),
            Some(PtpPortState15::Grandmaster)
        );
        // A reserved own class is not a grandmaster.
        assert_eq!(
            ptp_state_recommendation(&bmca(128, 0, 1), None, 0.0, 6.0),
            None
        );
        assert_eq!(
            ptp_state_recommendation(&bmca(128, 249, 1), Some(&master), 1.0, 6.0),
            None
        );
        // A fresh reserved remote is corrupt announce data,
        // not a master to follow; a stale one is absent.
        assert_eq!(
            ptp_state_recommendation(&capable, Some(&bmca(0, 0, 2)), 1.0, 6.0),
            None
        );
        assert_eq!(
            ptp_state_recommendation(&capable, Some(&bmca(0, 0, 2)), 60.0, 6.0),
            Some(PtpPortState15::Grandmaster)
        );
        // A fresh class-255 remote must not be master, so
        // it does not make this clock a slave.
        assert_eq!(
            ptp_state_recommendation(&capable, Some(&bmca(0, 255, 2)), 1.0, 6.0),
            Some(PtpPortState15::Grandmaster)
        );
        assert_eq!(
            ptp_state_recommendation(&slave_only, Some(&bmca(0, 255, 2)), 1.0, 6.0),
            Some(PtpPortState15::Listening)
        );
    }

    // ---- format_posix_tz sanitises forged structs into a
    // ---- different, parseable zone (proof2 pins that
    // ---- parse-back); callers who need refuse-never-repair
    // ---- get a checked form. Same for
    // ---- tz_write_zone_from_parsed, which cloned forged
    // ---- oversized zones unboundedly.

    #[test]
    fn proof24_format_posix_tz_checked_refuses_forged() {
        use crate::leap14::{format_posix_tz, format_posix_tz_checked};
        use crate::leap9::parse_posix_tz;
        let good = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        assert_eq!(format_posix_tz_checked(&good), Some(format_posix_tz(&good)));
        for forged in [
            {
                let mut tz = good.clone();
                tz.std_name = "Evil Name>EST5EDT,M1.1.0,M2.1.0".to_string();
                tz
            },
            {
                let mut tz = good.clone();
                tz.std_offset_secs = i32::MIN;
                tz
            },
            {
                let mut tz = good.clone();
                tz.dst.as_mut().unwrap().start.secs_of_day = i32::MAX;
                tz
            },
            {
                let mut tz = good.clone();
                tz.dst.as_mut().unwrap().offset_secs = tz.std_offset_secs;
                tz
            },
        ] {
            assert_eq!(format_posix_tz_checked(&forged), None, "forged {forged:?}");
            // The legacy sanitising form still parses back
            // (proof2 contract, unchanged).
            assert!(parse_posix_tz(&format_posix_tz(&forged)).is_ok());
        }
    }

    #[test]
    fn proof24_tz_write_zone_from_parsed_checked_bounds_clone() {
        use crate::leap14::{tz_write_zone_from_parsed, tz_write_zone_from_parsed_checked};
        use crate::leap9::{TzTransition, TzType, TzifZone};
        let valid = TzifZone {
            version: 2,
            transitions: vec![TzTransition {
                unix: 1_700_000_000,
                type_index: 0,
            }],
            types: vec![TzType {
                offset_secs: -18_000,
                is_dst: false,
                abbrev: "EST".to_string(),
            }],
            leap_seconds: vec![],
            footer: Some("EST5".to_string()),
        };
        assert_eq!(
            tz_write_zone_from_parsed_checked(&valid),
            Some(tz_write_zone_from_parsed(&valid))
        );
        // Oversized forged zone: checked form refuses
        // before cloning; the legacy form no longer clones
        // it either (it yields an empty, unwritable zone).
        let mut oversized = valid.clone();
        oversized.transitions = (0..=4096i64)
            .map(|unix| TzTransition {
                unix,
                type_index: 0,
            })
            .collect();
        assert_eq!(tz_write_zone_from_parsed_checked(&oversized), None);
        assert!(tz_write_zone_from_parsed(&oversized).types.is_empty());
        // Structurally forged zones refuse checked too.
        let mut bad_abbrev = valid.clone();
        bad_abbrev.types[0].abbrev = "E\u{7}T".to_string();
        assert_eq!(tz_write_zone_from_parsed_checked(&bad_abbrev), None);
        let mut bad_index = valid.clone();
        bad_index.transitions[0].type_index = 7;
        assert_eq!(tz_write_zone_from_parsed_checked(&bad_index), None);
    }
}
