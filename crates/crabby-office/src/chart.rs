//! Chart analytics (Leap-33): trendlines, error bars and data
//! labels over one numeric series — the model behind the
//! Sheets Data > Chart panel, the `--chart` CLI and the
//! `sheets_chart` agent verb (one shared entry point,
//! [`analyse_chart`], so every surface refuses identically).
//!
//! Honest scope: this computes the analytics Excel/LibreOffice
//! attach to a chart series (linear / logarithmic /
//! exponential / power / quadratic-polynomial trendlines and
//! moving averages, fixed / percent / standard-deviation /
//! standard-error error bars, value / category / share data
//! labels, forward/backward forecast points, equation and
//! R-squared). It does not create an editable chart part in
//! .xlsx/.ods/.pptx — Slides bar charts still export as
//! labelled shapes (see GAPS.md) — and the GUI panel draws
//! bars + trendline + error caps from this report, not from a
//! second implementation. Bounds refuse, never clamp.

/// Most points one series may carry.
pub const MAX_CHART_POINTS: usize = 512;
/// Most forecast points in either direction.
pub const MAX_FORECAST: usize = 64;
/// Longest category label, in chars.
pub const MAX_LABEL_CHARS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TrendKind {
    Linear,
    Logarithmic,
    Exponential,
    Power,
    Polynomial2,
    MovingAverage { period: usize },
}

impl TrendKind {
    pub fn token(&self) -> String {
        match self {
            TrendKind::Linear => "linear".into(),
            TrendKind::Logarithmic => "log".into(),
            TrendKind::Exponential => "exp".into(),
            TrendKind::Power => "power".into(),
            TrendKind::Polynomial2 => "poly2".into(),
            TrendKind::MovingAverage { period } => format!("moving:{period}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ErrorKind {
    None,
    Fixed(f64),
    Percent(f64),
    StdDev(f64),
    StdErr,
}

impl ErrorKind {
    pub fn token(&self) -> String {
        match self {
            ErrorKind::None => "none".into(),
            ErrorKind::Fixed(v) => format!("fixed:{v}"),
            ErrorKind::Percent(v) => format!("percent:{v}"),
            ErrorKind::StdDev(v) => format!("stdev:{v}"),
            ErrorKind::StdErr => "stderr".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelKind {
    None,
    Value,
    Category,
    Share,
    ValueCategory,
}

impl LabelKind {
    pub fn token(&self) -> &'static str {
        match self {
            LabelKind::None => "none",
            LabelKind::Value => "value",
            LabelKind::Category => "category",
            LabelKind::Share => "share",
            LabelKind::ValueCategory => "value-category",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ChartSpec {
    pub trend: TrendKind,
    pub forecast_forward: usize,
    pub forecast_back: usize,
    /// Force the linear intercept (Excel "set intercept").
    pub intercept: Option<f64>,
    pub error: ErrorKind,
    pub labels: LabelKind,
}

impl Default for ChartSpec {
    fn default() -> Self {
        Self {
            trend: TrendKind::Linear,
            forecast_forward: 0,
            forecast_back: 0,
            intercept: None,
            error: ErrorKind::None,
            labels: LabelKind::Value,
        }
    }
}

impl ChartSpec {
    /// Parse the shared spec spelling, e.g.
    /// `trend:linear forecast:3 back:1 error:percent:5
    /// labels:value intercept:0`. Unknown tokens refuse.
    pub fn parse(text: &str) -> Result<ChartSpec, String> {
        let mut spec = ChartSpec::default();
        for token in text.split_whitespace() {
            let (key, value) = token
                .split_once(':')
                .ok_or_else(|| format!("chart spec token {token:?} needs key:value"))?;
            match key {
                "trend" => {
                    spec.trend = match value {
                        "linear" => TrendKind::Linear,
                        "log" | "logarithmic" => TrendKind::Logarithmic,
                        "exp" | "exponential" => TrendKind::Exponential,
                        "power" => TrendKind::Power,
                        "poly2" | "polynomial2" => TrendKind::Polynomial2,
                        other => match other.strip_prefix("moving:") {
                            Some(p) => {
                                let period: usize = p.parse().map_err(|_| {
                                    format!("moving-average period {p:?} is not a count")
                                })?;
                                TrendKind::MovingAverage { period }
                            }
                            None => {
                                // `trend:moving:3` splits at the
                                // first ':' so value is "moving"
                                // and the period rides in the
                                // rest of the token.
                                if value == "moving" {
                                    let rest =
                                        token.strip_prefix("trend:moving:").ok_or_else(|| {
                                            "trend:moving needs trend:moving:<period>".to_string()
                                        })?;
                                    let period: usize = rest.parse().map_err(|_| {
                                        format!("moving-average period {rest:?} is not a count")
                                    })?;
                                    TrendKind::MovingAverage { period }
                                } else {
                                    return Err(format!(
                                        "unknown trend {value:?} (linear|log|exp|power|poly2|moving:<period>)"
                                    ));
                                }
                            }
                        },
                    };
                }
                "forecast" => {
                    spec.forecast_forward = parse_bounded(value, "forecast", MAX_FORECAST)?;
                }
                "back" => {
                    spec.forecast_back = parse_bounded(value, "back", MAX_FORECAST)?;
                }
                "intercept" => {
                    let v: f64 = value
                        .parse()
                        .map_err(|_| format!("intercept {value:?} is not a number"))?;
                    if !v.is_finite() {
                        return Err("intercept must be finite".into());
                    }
                    spec.intercept = Some(v);
                }
                "error" => {
                    // error:percent:5 / error:fixed:2.5 /
                    // error:stdev:1 / error:stderr / error:none
                    let rest = token.strip_prefix("error:").unwrap_or(value);
                    spec.error = parse_error(rest)?;
                }
                "labels" => {
                    spec.labels = match value {
                        "none" => LabelKind::None,
                        "value" => LabelKind::Value,
                        "category" => LabelKind::Category,
                        "share" => LabelKind::Share,
                        "value-category" => LabelKind::ValueCategory,
                        other => {
                            return Err(format!(
                            "unknown labels {other:?} (none|value|category|share|value-category)"
                        ))
                        }
                    };
                }
                other => {
                    return Err(format!(
                    "unknown chart spec key {other:?} (trend|forecast|back|intercept|error|labels)"
                ))
                }
            }
        }
        Ok(spec)
    }

    pub fn token(&self) -> String {
        let mut parts = vec![format!("trend:{}", self.trend.token())];
        if self.forecast_forward > 0 {
            parts.push(format!("forecast:{}", self.forecast_forward));
        }
        if self.forecast_back > 0 {
            parts.push(format!("back:{}", self.forecast_back));
        }
        if let Some(i) = self.intercept {
            parts.push(format!("intercept:{i}"));
        }
        parts.push(format!("error:{}", self.error.token()));
        parts.push(format!("labels:{}", self.labels.token()));
        parts.join(" ")
    }
}

fn parse_bounded(value: &str, key: &str, max: usize) -> Result<usize, String> {
    let n: usize = value
        .parse()
        .map_err(|_| format!("{key} {value:?} is not a count"))?;
    if n > max {
        return Err(format!(
            "{key} {n} exceeds the {max} bound; refusing, not clamping"
        ));
    }
    Ok(n)
}

fn parse_error(rest: &str) -> Result<ErrorKind, String> {
    let (kind, value) = match rest.split_once(':') {
        Some((k, v)) => (k, Some(v)),
        None => (rest, None),
    };
    let number = |v: Option<&str>| -> Result<f64, String> {
        let v = v.ok_or_else(|| format!("error:{kind} needs error:{kind}:<number>"))?;
        let n: f64 = v
            .parse()
            .map_err(|_| format!("error value {v:?} is not a number"))?;
        if !n.is_finite() || n < 0.0 {
            return Err("error value must be finite and not negative".into());
        }
        Ok(n)
    };
    match kind {
        "none" => Ok(ErrorKind::None),
        "stderr" => Ok(ErrorKind::StdErr),
        "fixed" => Ok(ErrorKind::Fixed(number(value)?)),
        "percent" => {
            let n = number(value)?;
            if n > 1000.0 {
                return Err("error percent over 1000 refuses".into());
            }
            Ok(ErrorKind::Percent(n))
        }
        "stdev" => {
            let n = number(value)?;
            if n > 10.0 {
                return Err("error stdev multiplier over 10 refuses".into());
            }
            Ok(ErrorKind::StdDev(n))
        }
        other => Err(format!(
            "unknown error kind {other:?} (none|fixed:<n>|percent:<n>|stdev:<n>|stderr)"
        )),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChartPoint {
    pub label: String,
    pub value: f64,
    /// Trendline value at this x (1-based), when defined
    /// (moving averages start at `period`).
    pub fitted: Option<f64>,
    pub error_plus: f64,
    pub error_minus: f64,
    pub data_label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChartReport {
    pub spec: ChartSpec,
    pub points: Vec<ChartPoint>,
    /// (x, fitted) for forecast_back points before x=1 and
    /// forecast_forward points after x=n, in x order.
    pub forecast: Vec<(f64, f64)>,
    pub equation: String,
    pub r_squared: Option<f64>,
    pub mean: f64,
    pub std_dev: f64,
}

impl ChartReport {
    pub fn summary(&self) -> String {
        format!(
            "{} point(s), {} trendline, {}, R2 {}, error {}, labels {}",
            self.points.len(),
            self.spec.trend.token(),
            self.equation,
            self.r_squared
                .map(|r| format!("{r:.4}"))
                .unwrap_or_else(|| "n/a".into()),
            self.spec.error.token(),
            self.spec.labels.token()
        )
    }

    /// Bounded report lines shared by GUI / CLI / agent.
    pub fn lines(&self, max_points: usize) -> Vec<String> {
        let mut out = vec![
            format!("Trendline: {} ({})", self.spec.trend.token(), self.equation),
            format!(
                "R-squared: {}",
                self.r_squared
                    .map(|r| format!("{r:.4}"))
                    .unwrap_or_else(|| "n/a (moving average)".into())
            ),
            format!(
                "Mean {:.4}, standard deviation {:.4}, error bars {}",
                self.mean,
                self.std_dev,
                self.spec.error.token()
            ),
        ];
        for (i, p) in self.points.iter().take(max_points).enumerate() {
            out.push(format!(
                "{}. {} = {}{} (trend {}, error +{:.4}/-{:.4})",
                i + 1,
                p.label,
                fmt_num(p.value),
                if p.data_label.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", p.data_label)
                },
                p.fitted.map(fmt_num).unwrap_or_else(|| "n/a".into()),
                p.error_plus,
                p.error_minus
            ));
        }
        if self.points.len() > max_points {
            out.push(format!(
                "... and {} more point(s)",
                self.points.len() - max_points
            ));
        }
        for (x, y) in &self.forecast {
            out.push(format!("Forecast x={} -> {}", fmt_num(*x), fmt_num(*y)));
        }
        out.push("Analytics only: no editable chart part is written to .xlsx/.ods/.pptx.".into());
        out
    }
}

pub fn fmt_num(v: f64) -> String {
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        let s = format!("{v:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// The one shared entry point. `labels` may be empty (points
/// are then labelled 1..n); when given it must match `values`.
pub fn analyse_chart(
    labels: &[String],
    values: &[f64],
    spec: ChartSpec,
) -> Result<ChartReport, String> {
    if values.len() < 2 {
        return Err(format!(
            "chart series needs at least 2 points, got {}",
            values.len()
        ));
    }
    if values.len() > MAX_CHART_POINTS {
        return Err(format!(
            "chart series has {} points, over the {MAX_CHART_POINTS} bound; refusing, not truncating",
            values.len()
        ));
    }
    if !labels.is_empty() && labels.len() != values.len() {
        return Err(format!(
            "{} label(s) for {} value(s); they must match",
            labels.len(),
            values.len()
        ));
    }
    for (i, v) in values.iter().enumerate() {
        if !v.is_finite() {
            return Err(format!("point {} is not finite", i + 1));
        }
    }
    let labels: Vec<String> = if labels.is_empty() {
        (1..=values.len()).map(|i| i.to_string()).collect()
    } else {
        for label in labels {
            if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "category label {label:?} is over {MAX_LABEL_CHARS} chars or holds control characters"
                ));
            }
        }
        labels.to_vec()
    };
    if spec.intercept.is_some() && spec.trend != TrendKind::Linear {
        return Err("a forced intercept applies to the linear trendline only".into());
    }
    let n = values.len() as f64;
    let xs: Vec<f64> = (1..=values.len()).map(|i| i as f64).collect();
    let mean = values.iter().sum::<f64>() / n;
    let var = values.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / n;
    let std_dev = var.sqrt();

    // Fit: returns (equation, fitted-at-x closure values for
    // the data xs, forecast evaluator).
    let (equation, fitted, predict): (String, Vec<Option<f64>>, Box<dyn Fn(f64) -> Option<f64>>) =
        match spec.trend {
            TrendKind::Linear => {
                let (slope, intercept) = match spec.intercept {
                    Some(b) => {
                        let num: f64 = xs.iter().zip(values).map(|(x, y)| x * (y - b)).sum();
                        let den: f64 = xs.iter().map(|x| x * x).sum();
                        (num / den, b)
                    }
                    None => linregress(&xs, values)?,
                };
                let f = move |x: f64| Some(slope * x + intercept);
                (
                    format!("y = {}x + {}", fmt_num(slope), fmt_num(intercept)),
                    xs.iter().map(|x| f(*x)).collect(),
                    Box::new(f),
                )
            }
            TrendKind::Logarithmic => {
                let lx: Vec<f64> = xs.iter().map(|x| x.ln()).collect();
                let (slope, intercept) = linregress(&lx, values)?;
                let f = move |x: f64| {
                    if x > 0.0 {
                        Some(slope * x.ln() + intercept)
                    } else {
                        None
                    }
                };
                (
                    format!("y = {} ln(x) + {}", fmt_num(slope), fmt_num(intercept)),
                    xs.iter().map(|x| f(*x)).collect(),
                    Box::new(f),
                )
            }
            TrendKind::Exponential => {
                if values.iter().any(|v| *v <= 0.0) {
                    return Err("exponential trendline needs every value > 0; refusing".into());
                }
                let ly: Vec<f64> = values.iter().map(|v| v.ln()).collect();
                let (slope, intercept) = linregress(&xs, &ly)?;
                let a = intercept.exp();
                let f = move |x: f64| Some(a * (slope * x).exp());
                (
                    format!("y = {} e^({}x)", fmt_num(a), fmt_num(slope)),
                    xs.iter().map(|x| f(*x)).collect(),
                    Box::new(f),
                )
            }
            TrendKind::Power => {
                if values.iter().any(|v| *v <= 0.0) {
                    return Err("power trendline needs every value > 0; refusing".into());
                }
                let lx: Vec<f64> = xs.iter().map(|x| x.ln()).collect();
                let ly: Vec<f64> = values.iter().map(|v| v.ln()).collect();
                let (slope, intercept) = linregress(&lx, &ly)?;
                let a = intercept.exp();
                let f = move |x: f64| {
                    if x > 0.0 {
                        Some(a * x.powf(slope))
                    } else {
                        None
                    }
                };
                (
                    format!("y = {} x^{}", fmt_num(a), fmt_num(slope)),
                    xs.iter().map(|x| f(*x)).collect(),
                    Box::new(f),
                )
            }
            TrendKind::Polynomial2 => {
                if values.len() < 3 {
                    return Err("quadratic trendline needs at least 3 points".into());
                }
                let (a, b, c) = poly2(&xs, values)?;
                let f = move |x: f64| Some(a * x * x + b * x + c);
                (
                    format!("y = {}x^2 + {}x + {}", fmt_num(a), fmt_num(b), fmt_num(c)),
                    xs.iter().map(|x| f(*x)).collect(),
                    Box::new(f),
                )
            }
            TrendKind::MovingAverage { period } => {
                if period < 2 || period > values.len() {
                    return Err(format!(
                        "moving-average period {period} must be 2..={}; refusing, not clamping",
                        values.len()
                    ));
                }
                let vals: Vec<f64> = values.to_vec();
                let fitted: Vec<Option<f64>> = (0..values.len())
                    .map(|i| {
                        if i + 1 < period {
                            None
                        } else {
                            Some(vals[i + 1 - period..=i].iter().sum::<f64>() / period as f64)
                        }
                    })
                    .collect();
                if spec.forecast_forward > 0 || spec.forecast_back > 0 {
                    return Err("a moving average has no forecast; refusing forecast points".into());
                }
                (
                    format!("{period}-point moving average"),
                    fitted,
                    Box::new(|_| None),
                )
            }
        };

    // R-squared over points with a fitted value (not for a
    // moving average, matching Excel which shows none).
    let r_squared = if matches!(spec.trend, TrendKind::MovingAverage { .. }) {
        None
    } else {
        let pairs: Vec<(f64, f64)> = values
            .iter()
            .zip(&fitted)
            .filter_map(|(y, f)| f.map(|f| (*y, f)))
            .collect();
        let ss_tot: f64 = pairs.iter().map(|(y, _)| (y - mean) * (y - mean)).sum();
        let ss_res: f64 = pairs.iter().map(|(y, f)| (y - f) * (y - f)).sum();
        if ss_tot == 0.0 {
            Some(if ss_res == 0.0 { 1.0 } else { 0.0 })
        } else {
            Some(1.0 - ss_res / ss_tot)
        }
    };

    let total: f64 = values.iter().sum();
    let points: Vec<ChartPoint> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let err = match spec.error {
                ErrorKind::None => 0.0,
                ErrorKind::Fixed(f) => f,
                ErrorKind::Percent(p) => v.abs() * p / 100.0,
                ErrorKind::StdDev(m) => std_dev * m,
                ErrorKind::StdErr => std_dev / n.sqrt(),
            };
            let data_label = match spec.labels {
                LabelKind::None => String::new(),
                LabelKind::Value => fmt_num(*v),
                LabelKind::Category => labels[i].clone(),
                LabelKind::Share => {
                    if total == 0.0 {
                        "n/a".into()
                    } else {
                        format!("{:.1}%", v / total * 100.0)
                    }
                }
                LabelKind::ValueCategory => format!("{}: {}", labels[i], fmt_num(*v)),
            };
            ChartPoint {
                label: labels[i].clone(),
                value: *v,
                fitted: fitted[i],
                error_plus: err,
                error_minus: err,
                data_label,
            }
        })
        .collect();

    let mut forecast = Vec::new();
    for k in (1..=spec.forecast_back).rev() {
        let x = 1.0 - k as f64;
        match predict(x) {
            Some(y) if y.is_finite() => forecast.push((x, y)),
            _ => {
                return Err(format!(
                    "trendline is undefined at forecast x={}; refusing the whole forecast",
                    fmt_num(x)
                ))
            }
        }
    }
    for k in 1..=spec.forecast_forward {
        let x = n + k as f64;
        match predict(x) {
            Some(y) if y.is_finite() => forecast.push((x, y)),
            _ => {
                return Err(format!(
                    "trendline is undefined at forecast x={}; refusing the whole forecast",
                    fmt_num(x)
                ))
            }
        }
    }

    Ok(ChartReport {
        spec,
        points,
        forecast,
        equation,
        r_squared,
        mean,
        std_dev,
    })
}

fn linregress(xs: &[f64], ys: &[f64]) -> Result<(f64, f64), String> {
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let den: f64 = xs.iter().map(|x| (x - mx) * (x - mx)).sum();
    if den == 0.0 {
        return Err("trendline undefined: every x is identical".into());
    }
    let slope: f64 = xs
        .iter()
        .zip(ys)
        .map(|(x, y)| (x - mx) * (y - my))
        .sum::<f64>()
        / den;
    Ok((slope, my - slope * mx))
}

/// Least-squares quadratic via the 3x3 normal equations
/// (Gaussian elimination with partial pivoting).
fn poly2(xs: &[f64], ys: &[f64]) -> Result<(f64, f64, f64), String> {
    let mut m = [[0.0f64; 4]; 3];
    for (x, y) in xs.iter().zip(ys) {
        let powers = [x * x, *x, 1.0];
        for r in 0..3 {
            for c in 0..3 {
                m[r][c] += powers[r] * powers[c];
            }
            m[r][3] += powers[r] * y;
        }
    }
    for col in 0..3 {
        let pivot = (col..3)
            .max_by(|a, b| m[*a][col].abs().partial_cmp(&m[*b][col].abs()).unwrap())
            .unwrap();
        if m[pivot][col].abs() < 1e-12 {
            return Err("quadratic trendline is singular for this series".into());
        }
        m.swap(col, pivot);
        for row in 0..3 {
            if row != col {
                let factor = m[row][col] / m[col][col];
                for c in col..4 {
                    m[row][c] -= factor * m[col][c];
                }
            }
        }
    }
    Ok((m[0][3] / m[0][0], m[1][3] / m[1][1], m[2][3] / m[2][2]))
}

/// Extract a chart series from a sheet rectangle: one
/// numeric column, or two columns (category labels +
/// numeric values). A header row whose value cell is
/// non-numeric text is skipped and named in the returned
/// title. Non-numeric value cells refuse with the cell
/// named — never silently dropped or zero-filled.
pub fn series_from_sheet(
    sheet: &crate::sheet::Sheet,
    lo: crate::sheet::CellAddr,
    hi: crate::sheet::CellAddr,
) -> Result<(String, Vec<String>, Vec<f64>), String> {
    use crate::sheet::CellValue;
    let cols = hi.col - lo.col + 1;
    if cols > 2 {
        return Err(format!(
            "chart range has {cols} columns; use one numeric column or labels + values"
        ));
    }
    let rows = hi.row - lo.row + 1;
    if rows as usize > MAX_CHART_POINTS + 1 {
        return Err(format!(
            "chart range has {rows} rows, over the {MAX_CHART_POINTS}-point bound"
        ));
    }
    let value_col = hi.col;
    let mut title = String::new();
    let mut labels = Vec::new();
    let mut values = Vec::new();
    for row in lo.row..=hi.row {
        let addr = crate::sheet::CellAddr::new(value_col, row);
        match sheet.value(addr) {
            CellValue::Number(n) => {
                values.push(n);
                if cols == 2 {
                    labels.push(sheet.display(crate::sheet::CellAddr::new(lo.col, row)));
                }
            }
            CellValue::Text(text) if values.is_empty() && row == lo.row => {
                title = text;
            }
            CellValue::Empty => {
                return Err(format!(
                    "chart value cell {} is empty; refusing to zero-fill",
                    addr.name()
                ))
            }
            other => {
                return Err(format!(
                    "chart value cell {} is not numeric ({})",
                    addr.name(),
                    other.display()
                ))
            }
        }
    }
    if cols == 1 {
        labels.clear();
    }
    Ok((title, labels, values))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(text: &str) -> ChartSpec {
        ChartSpec::parse(text).unwrap()
    }

    #[test]
    fn linear_trendline_forecast_error_and_labels() {
        let labels: Vec<String> = ["Jan", "Feb", "Mar", "Apr"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let report = analyse_chart(
            &labels,
            &[10.0, 20.0, 30.0, 40.0],
            spec("trend:linear forecast:2 error:percent:10 labels:value-category"),
        )
        .unwrap();
        assert_eq!(report.equation, "y = 10x + 0");
        assert_eq!(report.r_squared, Some(1.0));
        assert_eq!(report.forecast, vec![(5.0, 50.0), (6.0, 60.0)]);
        assert_eq!(report.points[1].error_plus, 2.0);
        assert_eq!(report.points[0].data_label, "Jan: 10");
        assert!(report.summary().contains("linear"));
        assert!(report.lines(2).iter().any(|l| l.contains("more point")));
    }

    #[test]
    fn exp_power_log_poly_and_moving_average() {
        let exp = analyse_chart(&[], &[2.0, 4.0, 8.0, 16.0], spec("trend:exp")).unwrap();
        assert!(exp.r_squared.unwrap() > 0.999);
        assert!(analyse_chart(&[], &[2.0, -1.0, 8.0], spec("trend:exp")).is_err());
        assert!(analyse_chart(&[], &[2.0, 0.0, 8.0], spec("trend:power")).is_err());
        let power = analyse_chart(&[], &[1.0, 4.0, 9.0, 16.0], spec("trend:power")).unwrap();
        assert!(power.r_squared.unwrap() > 0.999);
        let log = analyse_chart(&[], &[0.0, 1.0, 2.0], spec("trend:log back:1"));
        assert!(log.is_err(), "log undefined at x=0 refuses forecast");
        let poly = analyse_chart(&[], &[1.0, 4.0, 9.0, 16.0], spec("trend:poly2")).unwrap();
        assert_eq!(poly.equation, "y = 1x^2 + 0x + 0");
        let ma = analyse_chart(
            &[],
            &[10.0, 20.0, 30.0, 40.0],
            spec("trend:moving:2 error:stdev:1 labels:share"),
        )
        .unwrap();
        assert_eq!(ma.points[0].fitted, None);
        assert_eq!(ma.points[1].fitted, Some(15.0));
        assert_eq!(ma.r_squared, None);
        assert_eq!(ma.points[3].data_label, "40.0%");
        assert!(analyse_chart(&[], &[1.0, 2.0], spec("trend:moving:3")).is_err());
        assert!(analyse_chart(&[], &[1.0, 2.0, 3.0], spec("trend:moving:2 forecast:1")).is_err());
    }

    #[test]
    fn bounds_and_spec_refusals_never_clamp() {
        assert!(ChartSpec::parse("trend:bogus").is_err());
        assert!(ChartSpec::parse("forecast:999").is_err());
        assert!(ChartSpec::parse("error:percent:-5").is_err());
        assert!(ChartSpec::parse("wat:1").is_err());
        assert!(analyse_chart(&[], &[1.0], ChartSpec::default()).is_err());
        assert!(analyse_chart(&["a".into()], &[1.0, 2.0], ChartSpec::default()).is_err());
        assert!(analyse_chart(&[], &[1.0, f64::NAN], ChartSpec::default()).is_err());
        let forced = analyse_chart(&[], &[3.0, 5.0, 7.0], spec("intercept:1")).unwrap();
        assert_eq!(forced.equation, "y = 2x + 1");
        assert!(analyse_chart(&[], &[3.0, 5.0], spec("trend:log intercept:1")).is_err());
        // Round-trip token spelling.
        let s = spec("trend:moving:3 forecast:2 error:stderr labels:share");
        assert_eq!(ChartSpec::parse(&s.token()).unwrap(), s);
    }
}
