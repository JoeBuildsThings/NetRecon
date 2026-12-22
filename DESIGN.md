# NetRecon design

NetRecon reports facts about a domain. The page should read like a report: plain words, a quiet palette, and color only where it carries a status.

## Color

| Token | Value | Use |
| :--- | :--- | :--- |
| background | `#101413` | Page |
| surface | `#171c1a` | Summary panel and code boxes |
| divider | `#313936` | Lines between rows |
| control | `#6f7a75` | Borders of fields and buttons |
| text | `#e4e8e6` | Main text, main button fill |
| secondary | `#a7b0ab` | Labels and supporting text |
| placeholder | `#8a948f` | Placeholder text in fields |
| pass | `#6fcf97` | Status words only |
| warn | `#e0b050` | Status words and icons only |
| fail | `#f08a80` | Status words, icons and field errors only |

Status never depends on color alone. A word always says it too.

## Type

* IBM Plex Sans for all text, in weights 400, 500 and 600.
* JetBrains Mono 400 only for header values, DNS records, code and raw JSON.
* Sizes: page title 28 (32 on the start page), section title 20, body 16, details 14, grade 48.
* Sentence case. No all caps and no added letter spacing.

## Layout

* One column, at most 1080 pixels wide, with 24 pixels at the sides and 16 on phones.
* Sections are 48 pixels apart. Rows are separated by one line, not by cards.
* Fields and buttons are at least 44 pixels high. Corner radius is 6.
* No shadows, gradients or glow.

## Order of the results

1. Host, time of the check, and actions
2. Header grade with a sentence that explains it, and the hosting location
3. Findings, failures first, with the first one open
4. Security headers, closed until asked for
5. Certificate, DNS and mail, open ports
6. All details, including raw JSON

## Words

* Say what was found, then why it matters, then what to do.
* Use the exact name of the header or record.
* Do not call a server vulnerable because it shows a version.
* Say "Lookup failed" or "The check did not finish" when a result is unknown. Never show it as missing.
* The grade covers response headers only, so it is always called the header grade.
* A location from an IP address is always marked as approximate.

## Globe

It shows the approximate hosting location and nothing else. It moves to the marker once and then stays still. It does not draw a route, because NetRecon does not trace one.

## Technical limits

The content policy allows only files from this site. That rules out inline styles, inline scripts and hosted fonts. Values from a check go into the page as text, never as markup.
