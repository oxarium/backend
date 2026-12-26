//! QR codes as SVG: the checkout page's (QRIS) and the one that an
//! authenticator app reads (auth.md "Phase B: the second step").

use std::fmt::Write as _;

use qrcode::{Color, EcLevel, QrCode};

/// The QR code of `data` as an SVG element, its dark modules as one path;
/// nothing when `data` does not fit. `label` says what it is to whoever
/// cannot see it: plain words, no markup.
///
/// No `#` and no `%` in it: supabase-js puts a `data:` address before the
/// one of an authenticator, where a `#` ends the picture. So colours have
/// names here.
pub fn svg(data: &str, label: &str) -> Option<String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    let quiet = 4;
    let size = width + 2 * quiet;
    let mut path = String::new();
    for y in 0..width {
        let mut x = 0;
        while x < width {
            if colors[y * width + x] == Color::Dark {
                let start = x;
                while x < width && colors[y * width + x] == Color::Dark {
                    x += 1;
                }
                let _ = write!(path, "M{},{}h{}v1h-{}z", start + quiet, y + quiet, x - start, x - start);
            } else {
                x += 1;
            }
        }
    }
    Some(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" width=\"280\" height=\"280\" \
         role=\"img\" aria-label=\"{label}\" shape-rendering=\"crispEdges\">\
         <rect width=\"{size}\" height=\"{size}\" fill=\"white\"/><path d=\"{path}\" fill=\"black\"/></svg>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dark modules that the path draws, read back from the SVG.
    fn drawn(svg: &str, width: usize) -> Vec<bool> {
        let mut modules = vec![false; width * width];
        let Some(path) = svg.split("d=\"").nth(1).and_then(|rest| rest.split('"').next()) else { panic!("{svg}") };
        for run in path.split('M').filter(|run| !run.is_empty()) {
            let numbers: Vec<usize> =
                run.split(|c: char| !c.is_ascii_digit()).filter_map(|number| number.parse().ok()).collect();
            let (x, y, length) = (numbers[0] - 4, numbers[1] - 4, numbers[2]);
            modules[y * width + x..y * width + x + length].fill(true);
        }
        modules
    }

    #[test]
    fn the_picture_is_the_code_and_fits_into_an_address() {
        let data = "otpauth://totp/Shop:ana@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Shop";
        let Some(svg) = svg(data, "QR code") else { panic!("fits") };
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"), "{svg}");
        assert!(svg.contains("aria-label=\"QR code\""));
        assert!(!svg.contains(['#', '%', '\n']), "it stands in a data: address: {svg}");
        let Ok(code) = QrCode::with_error_correction_level(data, EcLevel::M) else { panic!("code") };
        let dark: Vec<bool> = code.to_colors().iter().map(|color| *color == Color::Dark).collect();
        assert_eq!(drawn(&svg, code.width()), dark);
    }

    #[test]
    fn what_does_not_fit_gives_nothing() {
        assert!(svg(&"x".repeat(8000), "QR code").is_none());
    }
}
