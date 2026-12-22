//! Proof round 27 seeded hostile/false-ready regressions.
use foundation::config::Value;
use std::collections::BTreeMap;

#[test]
fn deep_programmatic_config_value_drop_clone_eq_debug_do_not_overflow() {
    // Parser caps nesting at MAX_DEPTH, but Value is a public
    // enum: a programmatically built value (settings merge /
    // flatten / export paths clone, compare, Debug-format and
    // drop such values, and Config::set drops a refused
    // over-deep value) must not stack-overflow. Small explicit
    // stack so the depth is decisive rather than host-dependent.
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let mut v = Value::Integer(1);
            for i in 0..100_000 {
                v = if i % 2 == 0 {
                    Value::Array(vec![v])
                } else {
                    let mut t = BTreeMap::new();
                    t.insert("k".to_string(), v);
                    Value::Table(t)
                };
            }
            let cloned = v.clone();
            assert!(v == cloned);
            assert!(v != Value::Bool(true));
            let debug_len = format!("{v:?}").len();
            // Config::set refuses an over-deep value; the refused
            // value is dropped inside set and must not abort.
            let mut c = foundation::config::Config::new();
            c.set("v", cloned);
            assert!(c.is_empty());
            drop(v);
            debug_len
        })
        .unwrap();
    let debug_len = handle.join().unwrap();
    assert!(debug_len > 100_000, "{debug_len}");
}

#[test]
fn config_value_debug_matches_derived_rendering() {
    let mut t = BTreeMap::new();
    t.insert("a".to_string(), Value::Integer(1));
    t.insert(
        "b".to_string(),
        Value::Array(vec![
            Value::String("x".into()),
            Value::Float(1.5),
            Value::Bool(true),
        ]),
    );
    assert_eq!(
        format!("{:?}", Value::Table(t)),
        "Table({\"a\": Integer(1), \"b\": Array([String(\"x\"), Float(1.5), Bool(true)])})"
    );
    assert_eq!(format!("{:?}", Value::Array(vec![])), "Array([])");
    let mut empty = BTreeMap::new();
    empty.clear();
    assert_eq!(format!("{:?}", Value::Table(empty)), "Table({})");
    // Float equality keeps derived semantics: NaN != NaN, -0.0 == 0.0.
    assert!(Value::Float(f64::NAN) != Value::Float(f64::NAN));
    assert!(Value::Float(-0.0) == Value::Float(0.0));
}
