// Person-name detection and redaction: tokenizes text, matches first/surname
// patterns using wordlists, and replaces with generated person aliases.
use std::collections::HashSet;
use std::sync::LazyLock;

use crate::config::RewriteCategory;

use super::aliases::{is_generated_alias, random_name_suffix};
use super::{MappingStore, RewriteEvent, RewriteEventDirection};

pub(crate) static FIRST_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    super::load_word_set(include_str!(
        "../../wordlists/world_firstnames_minus_english_words.txt"
    ))
});
pub(crate) static SURNAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    super::load_word_set(include_str!(
        "../../wordlists/world_surnames_minus_english_words.txt"
    ))
});
pub(crate) static COMMON_AMBIGUOUS_SURNAMES: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| {
        [
            "baker",
            "black",
            "brown",
            "carpenter",
            "cook",
            "cooper",
            "fisher",
            "green",
            "hall",
            "hill",
            "hunter",
            "king",
            "long",
            "mason",
            "page",
            "porter",
            "smith",
            "stone",
            "turner",
            "walker",
            "white",
            "wood",
            "wright",
            "young",
        ]
        .into_iter()
        .collect()
    });
pub(crate) static ENGLISH_WORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    super::load_word_set(include_str!(
        "../../wordlists/english_words_excluding_names.txt"
    ))
});

#[derive(Clone)]
pub(crate) struct NameToken<'a> {
    pub start: usize,
    pub end: usize,
    pub text: &'a str,
    pub is_first_name: bool,
    pub is_explicit_surname: bool,
    pub is_surname: bool,
    pub is_english_word: bool,
}

/// Replaces person names in text with generated person/surname aliases.
pub(crate) fn apply_names(
    namespace: &str,
    store: &MappingStore,
    output: &mut String,
    events: &mut Vec<RewriteEvent>,
) {
    let current = output.clone();
    let words = tokenize_name_words(&current);
    let mut next = String::with_capacity(current.len());
    let mut last_copied = 0;
    let mut changed = false;
    let mut index = 0;

    while index < words.len() {
        let token = &words[index];
        if token.start < last_copied {
            index += 1;
            continue;
        }

        if let Some((matched, end, alias_prefix, consumed)) =
            matched_name_span(&current, &words, index)
        {
            let redacted = store.get_or_insert(namespace, RewriteCategory::Name, matched, || {
                format!("{alias_prefix}-{}", random_name_suffix())
            });
            if matched != redacted {
                next.push_str(&current[last_copied..token.start]);
                next.push_str(&redacted);
                last_copied = end;
                changed = true;
                events.push(RewriteEvent {
                    direction: RewriteEventDirection::OutboundRedact,
                    category: RewriteCategory::Name,
                    original: matched.to_string(),
                    redacted,
                });
            }
            index += consumed;
        } else {
            index += 1;
        }
    }

    if changed {
        next.push_str(&current[last_copied..]);
        *output = next;
    }
}

/// Tokenizes text into NameTokens, classifying each as first name, surname, or English word.
pub(crate) fn tokenize_name_words(input: &str) -> Vec<NameToken<'_>> {
    let chars = input.char_indices().collect::<Vec<_>>();
    let mut tokens = Vec::new();
    let mut index = 0;

    while index < chars.len() {
        if !chars[index].1.is_alphabetic() {
            index += 1;
            continue;
        }

        let start = chars[index].0;
        index += 1;

        while index < chars.len() {
            let ch = chars[index].1;
            if ch.is_alphabetic() {
                index += 1;
                continue;
            }

            let is_internal_separator = matches!(ch, '-' | '\'')
                && index + 1 < chars.len()
                && chars[index - 1].1.is_alphabetic()
                && chars[index + 1].1.is_alphabetic();
            if is_internal_separator {
                index += 1;
                continue;
            }

            break;
        }

        let end = chars
            .get(index)
            .map(|(offset, _)| *offset)
            .unwrap_or(input.len());
        let text = &input[start..end];
        let normalized = text.to_lowercase();
        let is_explicit_surname = SURNAMES.contains(normalized.as_str());
        tokens.push(NameToken {
            start,
            end,
            text,
            is_first_name: FIRST_NAMES.contains(normalized.as_str()),
            is_explicit_surname,
            is_surname: is_explicit_surname
                || COMMON_AMBIGUOUS_SURNAMES.contains(normalized.as_str()),
            is_english_word: ENGLISH_WORDS.contains(normalized.as_str()),
        });
    }

    tokens
}

/// Tries to match a name span at the given token index: 3-word full name, explicit first+surname, explicit surname-only, 2-word full name, or standalone surname.
pub(crate) fn matched_name_span<'a>(
    input: &'a str,
    tokens: &[NameToken<'a>],
    index: usize,
) -> Option<(&'a str, usize, &'static str, usize)> {
    if let Some(matched) = full_name_span(input, tokens, index, 3) {
        return Some((matched, tokens[index + 2].end, "person", 3));
    }
    if let Some(matched) = explicit_firstname_span(input, tokens, index) {
        return Some((matched, tokens[index + 1].end, "person", 2));
    }
    if let Some(matched) = explicit_surname_span(input, tokens, index) {
        return Some((matched, tokens[index + 1].end, "person", 2));
    }
    if let Some(matched) = full_name_span(input, tokens, index, 2) {
        return Some((matched, tokens[index + 1].end, "person", 2));
    }

    let token = &tokens[index];
    if token.is_surname
        && !token.is_first_name
        && !has_first_name_prefix_context(input, tokens, index)
        && !is_generated_alias(token.text)
    {
        return Some((token.text, token.end, "surname", 1));
    }

    None
}

/// Matches an N-token full name span where first/last tokens are in name wordlists.
pub(crate) fn full_name_span<'a>(
    input: &'a str,
    tokens: &[NameToken<'a>],
    index: usize,
    count: usize,
) -> Option<&'a str> {
    if index + count > tokens.len() {
        return None;
    }

    let slice = &tokens[index..index + count];
    if !tokens_are_whitespace_separated(input, slice) || !is_valid_full_name(slice) {
        return None;
    }

    let matched = &input[slice[0].start..slice[count - 1].end];
    if is_generated_alias(matched) {
        return None;
    }

    Some(matched)
}

/// Matches a first-name + surname pattern, excluding cases where a third surname token exists.
pub(crate) fn explicit_firstname_span<'a>(
    input: &'a str,
    tokens: &[NameToken<'a>],
    index: usize,
) -> Option<&'a str> {
    let slice = tokens.get(index..index + 2)?;
    if !tokens_are_whitespace_separated(input, slice)
        || !slice[0].is_first_name
        || !looks_like_possible_surname(&slice[1])
        || has_capitalized_prefix_context(input, tokens, index)
    {
        return None;
    }

    if let Some(longer_slice) = tokens.get(index..index + 3)
        && longer_slice[2].is_surname
        && tokens_are_whitespace_separated(input, longer_slice)
    {
        return None;
    }

    let matched = &input[slice[0].start..slice[1].end];
    if is_generated_alias(matched) {
        return None;
    }

    Some(matched)
}

/// Matches a two-token span ending in an explicit surname (from the surname wordlist, not a first name).
pub(crate) fn explicit_surname_span<'a>(
    input: &'a str,
    tokens: &[NameToken<'a>],
    index: usize,
) -> Option<&'a str> {
    let slice = tokens.get(index..index + 2)?;
    if !tokens_are_whitespace_separated(input, slice)
        || !slice[1].is_explicit_surname
        || slice[1].is_first_name
    {
        return None;
    }

    let matched = &input[slice[0].start..slice[1].end];
    if is_generated_alias(matched) {
        return None;
    }

    Some(matched)
}

/// Returns true if all tokens are adjacent and separated only by whitespace.
fn tokens_are_whitespace_separated(input: &str, tokens: &[NameToken<'_>]) -> bool {
    tokens.windows(2).all(|pair| {
        input[pair[0].end..pair[1].start]
            .chars()
            .all(char::is_whitespace)
    })
}

/// Validates that a token slice looks like a plausible full name (first + surname match, not common words).
fn is_valid_full_name(tokens: &[NameToken<'_>]) -> bool {
    let first_matches = tokens[0].is_first_name;
    let last_matches = tokens[tokens.len() - 1].is_surname;

    if !(first_matches || last_matches) {
        return false;
    }

    if tokens[0].is_english_word && !first_matches {
        return false;
    }
    if tokens[tokens.len() - 1].is_english_word && !last_matches {
        return false;
    }
    if tokens.len() == 3 && tokens[1].is_english_word {
        return false;
    }

    true
}

/// Returns true if the preceding token(s) include a first name (avoids redacting surname after first name).
fn has_first_name_prefix_context(input: &str, tokens: &[NameToken<'_>], index: usize) -> bool {
    if index >= 1
        && tokens[index - 1].is_first_name
        && tokens_are_whitespace_separated(input, &tokens[index - 1..=index])
    {
        return true;
    }

    index >= 2
        && tokens[index - 2].is_first_name
        && tokens_are_whitespace_separated(input, &tokens[index - 2..=index])
}

/// Returns true if the preceding and current tokens are both capitalized (likely not a standalone name).
fn has_capitalized_prefix_context(input: &str, tokens: &[NameToken<'_>], index: usize) -> bool {
    index >= 1
        && is_capitalized_token(tokens[index - 1].text)
        && is_capitalized_token(tokens[index].text)
        && tokens_are_whitespace_separated(input, &tokens[index - 1..=index])
}

/// Returns true if the token starts with an uppercase letter.
fn is_capitalized_token(token: &str) -> bool {
    token.chars().next().is_some_and(char::is_uppercase)
}

/// Returns true if a token could be a surname: is in the surname list, is not an English word, has hyphens, or has a surname-like suffix.
fn looks_like_possible_surname(token: &NameToken<'_>) -> bool {
    token.is_surname
        || !token.is_english_word
        || token.text.contains(['-', '\''])
        || has_common_surname_suffix(token.text)
}

/// Returns true if the token ends with a common surname suffix (son, sen, ez, ov, ski, etc.).
fn has_common_surname_suffix(token: &str) -> bool {
    let normalized = token.to_lowercase();
    [
        "son", "sen", "ez", "ov", "ova", "ski", "sky", "man", "berg", "stein", "wood", "well",
    ]
    .iter()
    .any(|suffix| normalized.ends_with(suffix))
}
