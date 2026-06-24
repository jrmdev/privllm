// Alias generation: produces redacted replacements for URLs, IPs, paths,
// domains, and other sensitive values with random suffixes.
use rand::Rng;

/// Generates a random 6-character alphanumeric suffix.
pub(crate) fn random_suffix() -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(6)
        .map(char::from)
        .collect()
}

/// Generates a random 6-character lowercase alphabetic suffix for name aliases.
pub(crate) fn random_name_suffix() -> String {
    let mut rng = rand::thread_rng();
    (0..6)
        .map(|_| char::from(rng.gen_range(b'a'..=b'z')))
        .collect()
}

/// Returns true if the value looks like a previously generated alias (to avoid double-redaction).
pub(crate) fn is_generated_alias(value: &str) -> bool {
    value.contains("example.local")
        || value.contains("localhost-")
        || value.contains("Privacy St")
        || has_generated_suffix(value, "auth-")
        || has_generated_suffix(value, "blacklist-")
        || has_generated_suffix(value, "card-")
        || has_generated_suffix(value, "cookie-")
        || has_generated_suffix(value, "header-")
        || has_generated_suffix(value, "person-")
        || has_generated_suffix(value, "phone-")
        || has_generated_suffix(value, "ssn-")
        || has_generated_suffix(value, "surname-")
        || is_generated_unix_path(value)
        || is_generated_windows_path(value)
        || is_generated_unc_path(value)
}

fn has_generated_suffix(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 6 && suffix.chars().all(|ch| ch.is_ascii_alphanumeric())
    })
}

fn is_generated_unix_path(value: &str) -> bool {
    let mut segments = value.split('/').filter(|segment| !segment.is_empty());
    let Some(first) = segments.next() else {
        return false;
    };
    let Some(suffix) = first.strip_prefix('x') else {
        return false;
    };
    suffix.len() == 6
        && suffix.chars().all(|ch| ch.is_ascii_alphanumeric())
        && segments.all(|segment| segment == first)
}

fn is_generated_windows_path(value: &str) -> bool {
    let Some((drive, rest)) = value.split_once(":\\") else {
        return false;
    };
    drive.len() == 1
        && drive.chars().all(|ch| ch.is_ascii_alphabetic())
        && is_generated_backslash_path(rest)
}

fn is_generated_unc_path(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("\\\\localhost-") else {
        return false;
    };
    let Some((suffix, tail)) = rest.split_once('\\') else {
        return false;
    };
    suffix.len() == 6 && suffix.chars().all(|ch| ch.is_ascii_alphanumeric()) && tail == suffix
}

fn is_generated_backslash_path(value: &str) -> bool {
    let mut segments = value.split('\\').filter(|segment| !segment.is_empty());
    let Some(first) = segments.next() else {
        return false;
    };
    let Some(suffix) = first.strip_prefix('x') else {
        return false;
    };
    suffix.len() == 6
        && suffix.chars().all(|ch| ch.is_ascii_alphanumeric())
        && segments.all(|segment| segment == first)
}

/// Generates a redacted URL alias preserving the scheme and TLD.
pub(crate) fn alias_url(original: &str, suffix: &str) -> String {
    let (scheme, rest) = original.split_once("://").unwrap_or(("https", original));
    let tld = rest
        .split(&['/', '?', '#'][..])
        .next()
        .and_then(|host| host.rsplit('.').next())
        .filter(|part| part.chars().all(|ch| ch.is_ascii_alphabetic()))
        .unwrap_or("local");
    let path = rest.find('/').map(|idx| &rest[idx..]).unwrap_or("/");
    let rewritten_path = path
        .chars()
        .map(|ch| match ch {
            '/' | '?' | '&' | '=' | '#' | '.' | '-' | '_' => ch,
            c if c.is_ascii_alphanumeric() => 'x',
            _ => ch,
        })
        .collect::<String>();
    format!("{scheme}://localhost-{suffix}.{tld}{rewritten_path}")
}

/// Generates a redacted IPv4 in the 127.x.x.1 range from the suffix bytes.
pub(crate) fn alias_ipv4(suffix: &str) -> String {
    let bytes = suffix.as_bytes();
    let a = bytes.first().copied().unwrap_or(b'1') % 250;
    let b = bytes.get(1).copied().unwrap_or(b'2') % 250;
    format!("127.{a}.{b}.1")
}

/// Generates a redacted Unix path alias preserving the number of segments.
pub(crate) fn alias_unix_path(original: &str, suffix: &str) -> String {
    let segments = original
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|_| format!("x{suffix}"))
        .collect::<Vec<_>>();
    format!("/{}", segments.join("/"))
}

/// Generates a redacted Windows path alias preserving the drive letter.
pub(crate) fn alias_windows_path(original: &str, suffix: &str) -> String {
    let drive = original.chars().next().unwrap_or('C');
    format!("{drive}:\\x{suffix}\\x{suffix}")
}

/// Generates a redacted UNC path alias.
pub(crate) fn alias_unc_path(_original: &str, suffix: &str) -> String {
    format!("\\\\localhost-{suffix}\\{suffix}")
}

/// Generates a redacted domain alias preserving the TLD.
pub(crate) fn alias_domain(original: &str, suffix: &str) -> String {
    let tld = original.rsplit('.').next().unwrap_or("local");
    format!("localhost-{suffix}.{tld}")
}
