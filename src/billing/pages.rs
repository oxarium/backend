//! The pages a payer sees on the workspace host: checkout (`/pay/<token>`)
//! and the printable receipt (`/receipts/<token>`). Plain HTML without
//! script: the QR is drawn here as SVG, the waiting page reloads itself
//! with a `refresh` header, forms post back to the same origin.

use std::fmt::Write as _;

use qrcode::{Color, EcLevel, QrCode};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::billing::model::{Method, PaymentStatus};
use crate::billing::payments::PaymentRow;

/// The one stylesheet of both pages (its hash is in the CSP).
pub const STYLE: &str = "\
body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f4f5f7;color:#16181d}\
main{max-width:30rem;margin:2rem auto;padding:1.5rem;background:#fff;border:1px solid #dcdfe4;border-radius:8px}\
h1{font-size:1.25rem;margin:0 0 .25rem}h2{font-size:1rem;margin:1.5rem 0 .5rem}\
.muted{color:#5b6270;font-size:.875rem}.amount{font-size:1.75rem;font-weight:600;margin:.5rem 0}\
dl{display:grid;grid-template-columns:auto 1fr;gap:.25rem 1rem;margin:0}dt{color:#5b6270}dd{margin:0;text-align:right}\
button,.button{display:block;width:100%;box-sizing:border-box;padding:.75rem 1rem;margin:.5rem 0;font:inherit;\
text-align:center;text-decoration:none;color:#fff;background:#1f4fd8;border:0;border-radius:6px;cursor:pointer}\
button.plain{color:#16181d;background:#fff;border:1px solid #c5cad3}\
select,input[type=file]{width:100%;box-sizing:border-box;padding:.5rem;font:inherit;margin:.25rem 0}\
.box{padding:1rem;border:1px solid #dcdfe4;border-radius:6px;margin:.75rem 0}\
.code{font:600 1.25rem ui-monospace,monospace;letter-spacing:.05em;user-select:all}\
.error{padding:.75rem 1rem;background:#fdecec;border:1px solid #f1b5b5;border-radius:6px;margin:.75rem 0}\
.ok{color:#136c36}.bad{color:#a12222}svg{display:block;margin:0 auto;max-width:100%;height:auto}\
.test{padding:.25rem .75rem;background:#fff3cd;border:1px solid #e6cf7a;border-radius:6px;font-size:.875rem}\
@media print{body{background:#fff}main{border:0;margin:0}.noprint{display:none}}";

/// Text for HTML content and double-quoted attributes.
pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// `150000` → `150.000` (the digit grouping payers in Indonesia read).
pub fn grouped(amount: i64) -> String {
    let digits = amount.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    if amount < 0 {
        out.push('-');
    }
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

/// Minor units shown in their currency: `Rp 25.000`, `US$ 20.00`.
pub fn money(currency: &str, amount: i64) -> String {
    match currency {
        "IDR" => format!("Rp {}", grouped(amount)),
        "USD" => format!("US$ {}.{:02}", grouped(amount / 100).replace('.', ","), amount % 100),
        _ => format!("{} {}", esc(currency), grouped(amount)),
    }
}

fn when(at: OffsetDateTime) -> String {
    let utc = at.to_offset(time::UtcOffset::UTC);
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", utc.year(), u8::from(utc.month()), utc.day(), utc.hour(), utc.minute())
}

fn method_label(method: Method) -> &'static str {
    match method {
        Method::Qris => "QRIS",
        Method::VirtualAccount => "Virtual account (bank transfer)",
        Method::Ewallet => "E-wallet",
        Method::Card => "Card",
        Method::ManualTransfer => "Manual bank transfer",
    }
}

fn channel_label(channel: &str) -> String {
    match channel {
        "bca" | "bni" | "bri" => channel.to_ascii_uppercase(),
        "permata" => "Permata".to_owned(),
        "gopay" => "GoPay".to_owned(),
        "dana" => "DANA".to_owned(),
        "shopeepay" => "ShopeePay".to_owned(),
        other => other.to_owned(),
    }
}

/// The QR of `data` as an SVG element (dark modules as one path), or
/// nothing when it does not fit a QR code.
pub fn qr_svg(data: &str) -> Option<String> {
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
         role=\"img\" aria-label=\"QR code to pay\" shape-rendering=\"crispEdges\">\
         <rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>"
    ))
}

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{}</title><style>{STYLE}</style></head>\
         <body><main>{body}</main></body></html>",
        esc(title)
    )
}

/// What the checkout page needs besides the payment.
pub struct CheckoutView<'a> {
    pub payment: &'a PaymentRow,
    pub project_name: &'a str,
    /// `(method, channels)` to choose from.
    pub options: &'a [(Method, Vec<&'static str>)],
    /// `/pay/<token>`.
    pub path: &'a str,
    /// A refusal to show (the provider's, or ours).
    pub error: Option<&'a str>,
    pub now: OffsetDateTime,
}

/// The page, and whether it should reload itself (it waits for a payment).
pub fn checkout(view: &CheckoutView<'_>) -> (String, bool) {
    let p = view.payment;
    let mut body = String::new();
    let _ = write!(
        body,
        "<p class=\"muted\">{}</p><h1>{}</h1><p class=\"amount\">{}</p>\
         <p class=\"muted\">Reference {}</p>",
        esc(view.project_name),
        esc(&p.product_name),
        money(&p.currency, p.payable()),
        esc(&p.reference)
    );
    if p.mode == crate::billing::model::Mode::Test {
        body.push_str("<p class=\"test\">Test mode: no real money moves.</p>");
    }
    if let Some(error) = view.error {
        let _ = write!(body, "<p class=\"error\" role=\"alert\">{}</p>", esc(error));
    }
    let mut waiting = false;
    match p.status {
        PaymentStatus::Paid | PaymentStatus::PartiallyRefunded | PaymentStatus::Refunded => {
            body.push_str("<h2 class=\"ok\">Payment received</h2><p>Thank you. A receipt was sent by email.</p>");
            if let Some(url) = &p.success_url {
                let _ = write!(body, "<a class=\"button\" href=\"{}\">Continue</a>", esc(url));
            }
        }
        PaymentStatus::Failed => {
            body.push_str("<h2 class=\"bad\">Payment failed</h2><p>Nothing was charged by this page.</p>");
            back_link(&mut body, p);
        }
        PaymentStatus::Expired => {
            body.push_str("<h2 class=\"bad\">This payment link has expired</h2>");
            back_link(&mut body, p);
        }
        PaymentStatus::AwaitingReview => {
            body.push_str(
                "<h2>Waiting for confirmation</h2><p>Your proof of transfer was received. The seller confirms \
                 manual transfers by hand; you get an email when it is done.</p>",
            );
            waiting = true;
        }
        PaymentStatus::Pending if p.expires_at <= view.now => {
            body.push_str("<h2 class=\"bad\">This payment link has expired</h2>");
            back_link(&mut body, p);
        }
        PaymentStatus::Pending => match p.method {
            None => choose_form(&mut body, view),
            Some(method) => {
                waiting = true;
                instructions(&mut body, view, method);
            }
        },
    }
    (shell(&format!("Pay {}", view.project_name), &body), waiting)
}

fn back_link(body: &mut String, p: &PaymentRow) {
    if let Some(url) = p.cancel_url.as_ref().or(p.success_url.as_ref()) {
        let _ = write!(body, "<a class=\"button\" href=\"{}\">Back to the shop</a>", esc(url));
    }
}

fn choose_form(body: &mut String, view: &CheckoutView<'_>) {
    if view.options.is_empty() {
        body.push_str("<p class=\"error\">The seller has no payment method set up yet.</p>");
        return;
    }
    body.push_str("<h2>How do you want to pay?</h2>");
    for (method, channels) in view.options {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"{}/method\"><input type=\"hidden\" name=\"method\" value=\"{}\">",
            esc(view.path),
            method.as_str()
        );
        if channels.len() > 1 {
            let _ = write!(body, "<label class=\"muted\">{}<select name=\"channel\">", method_label(*method));
            for channel in channels {
                let _ = write!(body, "<option value=\"{}\">{}</option>", esc(channel), esc(&channel_label(channel)));
            }
            body.push_str("</select></label>");
        } else if let Some(channel) = channels.first() {
            let _ = write!(body, "<input type=\"hidden\" name=\"channel\" value=\"{}\">", esc(channel));
        }
        let label = match channels.as_slice() {
            [one] => format!("{} ({})", method_label(*method), channel_label(one)),
            _ => method_label(*method).to_owned(),
        };
        let _ = write!(body, "<button type=\"submit\">Pay with {}</button></form>", esc(&label));
    }
}

fn instructions(body: &mut String, view: &CheckoutView<'_>, method: Method) {
    let p = view.payment;
    let Some(i) = &p.instructions else {
        body.push_str("<p>Preparing your payment… this page reloads by itself.</p>");
        return;
    };
    match method {
        Method::Qris => {
            body.push_str("<h2>Scan to pay</h2>");
            match i.qr_string.as_deref().and_then(qr_svg) {
                Some(svg) => body.push_str(&svg),
                None if i.qr_url.is_some() => {
                    let _ = write!(
                        body,
                        "<img src=\"{}/qr\" width=\"280\" height=\"280\" alt=\"QR code to pay\">",
                        esc(view.path)
                    );
                }
                None => body.push_str("<p class=\"error\">The QR code could not be drawn.</p>"),
            }
            body.push_str("<p class=\"muted\">Open your banking or wallet app and scan this QRIS code.</p>");
        }
        Method::VirtualAccount => {
            let _ = write!(
                body,
                "<h2>Transfer to this virtual account</h2><div class=\"box\"><dl><dt>Bank</dt><dd>{}</dd>\
                 <dt>Account number</dt><dd class=\"code\">{}</dd><dt>Amount</dt><dd class=\"code\">{}</dd></dl></div>",
                esc(&channel_label(i.bank.as_deref().unwrap_or(""))),
                esc(i.account_number.as_deref().unwrap_or("")),
                grouped(p.payable())
            );
        }
        Method::Ewallet | Method::Card => {
            if let Some(url) = i.redirect_url.as_deref().or(i.deeplink_url.as_deref()) {
                let _ = write!(
                    body,
                    "<h2>Continue at the payment provider</h2>\
                     <a class=\"button\" href=\"{}\" rel=\"noreferrer\">Continue to pay</a>",
                    esc(url)
                );
            }
            if let Some(svg) = i.qr_string.as_deref().and_then(qr_svg) {
                body.push_str(&svg);
            }
        }
        Method::ManualTransfer => {
            let _ = write!(
                body,
                "<h2>Transfer exactly this amount</h2><div class=\"box\"><dl><dt>Bank</dt><dd>{}</dd>\
                 <dt>Account number</dt><dd class=\"code\">{}</dd><dt>Account holder</dt><dd>{}</dd>\
                 <dt>Amount</dt><dd class=\"code\">{}</dd></dl></div>\
                 <p class=\"muted\">The last three digits ({}) identify your transfer: send the exact amount.</p>\
                 <h2>Then upload your proof of transfer</h2>\
                 <form method=\"post\" action=\"{}/proof\" enctype=\"multipart/form-data\">\
                 <input type=\"file\" name=\"proof\" accept=\"image/jpeg,image/png,application/pdf\" required>\
                 <p class=\"muted\">JPEG, PNG or PDF, at most 5 MB.</p>\
                 <button type=\"submit\">Upload proof</button></form>",
                esc(i.bank.as_deref().unwrap_or("")),
                esc(i.account_number.as_deref().unwrap_or("")),
                esc(i.account_holder.as_deref().unwrap_or("")),
                grouped(p.payable()),
                p.unique_code.unwrap_or(0),
                esc(view.path)
            );
        }
    }
    let _ = write!(
        body,
        "<p class=\"muted\">Waiting for your payment until {}. This page updates by itself.</p>",
        when(p.expires_at)
    );
}

/// What the receipt shows about the seller (the project's settings).
pub struct Seller<'a> {
    pub name: &'a str,
    pub address: Option<&'a str>,
    pub footer: Option<&'a str>,
}

pub struct CreditNote {
    pub number: String,
    pub amount: i64,
    pub at: OffsetDateTime,
}

/// The printable receipt of a paid payment (BL-10), with its credit notes.
pub fn receipt(p: &PaymentRow, seller: &Seller<'_>, buyer_email: Option<&str>, notes: &[CreditNote]) -> String {
    let mut body = String::new();
    let number = p.receipt_number.as_deref().unwrap_or("");
    // A test says so first (billing.md "Test payments have series of their own").
    if p.mode == crate::billing::model::Mode::Test {
        body.push_str("<p class=\"test\">This is a test: no money was paid.</p>");
    }
    let _ = write!(
        body,
        "<p class=\"muted\">Receipt</p><h1>{}</h1><p class=\"muted\">{}</p>",
        esc(number),
        esc(seller.name)
    );
    if let Some(address) = seller.address {
        let _ = write!(body, "<p class=\"muted\">{}</p>", esc(address).replace('\n', "<br>"));
    }
    let buyer = p.customer_name.as_deref().or(buyer_email).or(p.customer_email.as_deref()).unwrap_or("");
    let _ = write!(
        body,
        "<h2>Paid</h2><dl><dt>Buyer</dt><dd>{}</dd><dt>Item</dt><dd>{}</dd><dt>Amount</dt><dd>{}</dd>\
         <dt>Method</dt><dd>{}</dd><dt>Paid at</dt><dd>{}</dd><dt>Reference</dt><dd>{}</dd></dl>",
        esc(buyer),
        esc(&p.product_name),
        money(&p.currency, p.amount),
        p.method.map_or("", method_label),
        p.paid_at.map(when).unwrap_or_default(),
        esc(&p.reference)
    );
    for note in notes {
        let _ = write!(
            body,
            "<h2>Credit note {}</h2><dl><dt>Refunded</dt><dd>{}</dd><dt>Date</dt><dd>{}</dd>\
             <dt>For receipt</dt><dd>{}</dd></dl>",
            esc(&note.number),
            money(&p.currency, note.amount),
            when(note.at),
            esc(number)
        );
    }
    body.push_str("<p class=\"muted\">Prices include tax.</p>");
    if let Some(footer) = seller.footer {
        let _ = write!(body, "<p class=\"muted\">{}</p>", esc(footer).replace('\n', "<br>"));
    }
    let _ = write!(
        body,
        "<p class=\"muted noprint\">Print this page to keep it. Issued {}.</p>",
        p.paid_at.and_then(|at| at.format(&Rfc3339).ok()).unwrap_or_default()
    );
    shell(&format!("Receipt {number}"), &body)
}

/// A page for a link that names nothing (expired key, wrong host).
pub fn not_found() -> String {
    shell("Not found", "<h1>This link is not valid</h1><p class=\"muted\">Ask the seller for a new one.</p>")
}

/// The renewal page (`GET /renew/<token>`): what renewing costs now, and one
/// button. `offer`: product name, amount and currency; `None` when the
/// product can no longer be renewed.
pub fn renew(product_name: &str, period_end: OffsetDateTime, offer: Option<(i64, &str)>) -> String {
    let body = match offer {
        Some((amount, currency)) => format!(
            "<h1>Renew {}</h1><p class=\"muted\">Paid until {}</p><p class=\"amount\">{}</p>\
             <p class=\"muted\">The next period, at the current price.</p>\
             <form method=\"post\"><button type=\"submit\">Continue to payment</button></form>",
            esc(product_name),
            when(period_end),
            money(currency, amount)
        ),
        None => format!(
            "<h1>Renewal is not available</h1><p>{} can no longer be renewed here. Your access lasts until {}.</p>",
            esc(product_name),
            when(period_end)
        ),
    };
    shell("Renew", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_escaped_and_amounts_grouped() {
        assert_eq!(esc("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1.000");
        assert_eq!(grouped(150_417), "150.417");
        assert_eq!(grouped(999_999_999_999), "999.999.999.999");
        assert_eq!(grouped(-1500), "-1.500");
        assert_eq!(money("IDR", 25_000), "Rp 25.000");
        assert_eq!(money("USD", 5), "US$ 0.05");
        assert_eq!(money("USD", 2_000), "US$ 20.00");
        assert_eq!(money("EUR", 5), "EUR 5");
    }

    #[test]
    fn a_qr_is_drawn_from_the_string() {
        let svg = qr_svg("00020101021226620014COM.GO-JEK.WWW6304ABCD").unwrap_or_default();
        assert!(svg.starts_with("<svg") && svg.contains("<path d=\"M"), "{svg}");
        assert!(!svg.contains("script"));
        // Too long for any QR code.
        assert!(qr_svg(&"x".repeat(8000)).is_none());
    }
}
