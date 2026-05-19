// Multilingual street address detection: regex-based for Latin, CJK, Cyrillic,
// Arabic, and Devanagari scripts, plus multi-line block merging.
use regex::Regex;
use std::sync::LazyLock;

const COUNTRY_ALIASES: &[&str] = &[
    // A
    "Afghanistan",
    "افغانستان",
    "Afġānistān",
    "Albania",
    "Shqipëri",
    "Shqipëria",
    "Algeria",
    "Algérie",
    "الجزائر",
    "Dzayer",
    "American Samoa",
    "Amerika Sāmoa",
    "Andorra",
    "Angola",
    "Anguilla",
    "Antarctica",
    "Antigua and Barbuda",
    "Argentina",
    "República Argentina",
    "Armenia",
    "Հայաստան",
    "Hayastan",
    "Aruba",
    "Australia",
    "Austria",
    "Österreich",
    "Azerbaijan",
    "Azərbaycan",
    // B
    "Bahamas",
    "The Bahamas",
    "Bahrain",
    "البحرين",
    "Al Bahrain",
    "Bangladesh",
    "বাংলাদেশ",
    "Barbados",
    "Belarus",
    "Беларусь",
    "Bielaruś",
    "Belgium",
    "Belgique",
    "België",
    "Belgien",
    "Belize",
    "Benin",
    "Bénin",
    "Bermuda",
    "Bhutan",
    "འབྲུག",
    "Druk Yul",
    "Bolivia",
    "Estado Plurinacional de Bolivia",
    "Bonaire",
    "Bonaire, Sint Eustatius and Saba",
    "Bosnia and Herzegovina",
    "Bosna i Hercegovina",
    "Bosnia",
    "Botswana",
    "Bouvet Island",
    "Brazil",
    "Brasil",
    "British Indian Ocean Territory",
    "Brunei",
    "Brunei Darussalam",
    "Bulgaria",
    "България",
    "Bǎlgariya",
    "Burkina Faso",
    "Burundi",
    // C
    "Cabo Verde",
    "Cape Verde",
    "Cambodia",
    "កម្ពុជា",
    "Kampuchea",
    "Cameroon",
    "Cameroun",
    "Canada",
    "Cayman Islands",
    "Central African Republic",
    "République centrafricaine",
    "Chad",
    "Tchad",
    "تشاد",
    "Chile",
    "China",
    "People's Republic of China",
    "PRC",
    "中国",
    "中國",
    "中华人民共和国",
    "中華人民共和國",
    "Zhōngguó",
    "Christmas Island",
    "Cocos Islands",
    "Cocos (Keeling) Islands",
    "Colombia",
    "Comoros",
    "Comores",
    "جزر القمر",
    "Congo",
    "Republic of the Congo",
    "Congo-Brazzaville",
    "République du Congo",
    "Democratic Republic of the Congo",
    "DRC",
    "Congo-Kinshasa",
    "République démocratique du Congo",
    "Cook Islands",
    "Costa Rica",
    "Cote d'Ivoire",
    "Côte d'Ivoire",
    "Ivory Coast",
    "Croatia",
    "Hrvatska",
    "Cuba",
    "Curacao",
    "Curaçao",
    "Cyprus",
    "Κύπρος",
    "Kıbrıs",
    "Czechia",
    "Czech Republic",
    "Česko",
    "Česká republika",
    // D
    "Denmark",
    "Danmark",
    "Djibouti",
    "جيبوتي",
    "Dominica",
    "Dominican Republic",
    "República Dominicana",
    // E
    "Ecuador",
    "Egypt",
    "مصر",
    "Misr",
    "El Salvador",
    "Equatorial Guinea",
    "Guinea Ecuatorial",
    "Guinée équatoriale",
    "Eritrea",
    "ኤርትራ",
    "Estonia",
    "Eesti",
    "Eswatini",
    "Swaziland",
    "eSwatini",
    "Ethiopia",
    "ኢትዮጵያ",
    "Ityop'iya",
    // F
    "Falkland Islands",
    "Islas Malvinas",
    "Faroe Islands",
    "Føroyar",
    "Færøerne",
    "Fiji",
    "Viti",
    "Finland",
    "Suomi",
    "France",
    "République française",
    "French Guiana",
    "Guyane",
    "French Polynesia",
    "Polynésie française",
    "French Southern Territories",
    // G
    "Gabon",
    "Gambia",
    "The Gambia",
    "Georgia",
    "საქართველო",
    "Sakartvelo",
    "Germany",
    "Deutschland",
    "Bundesrepublik Deutschland",
    "Ghana",
    "Gibraltar",
    "Greece",
    "Ελλάδα",
    "Hellas",
    "Elláda",
    "Greenland",
    "Kalaallit Nunaat",
    "Grønland",
    "Grenada",
    "Guadeloupe",
    "Guam",
    "Guåhan",
    "Guatemala",
    "Guernsey",
    "Guinea",
    "Guinée",
    "Guinea-Bissau",
    "Guiné-Bissau",
    "Guyana",
    // H
    "Haiti",
    "Haïti",
    "Ayiti",
    "Heard Island and McDonald Islands",
    "Holy See",
    "Vatican",
    "Vatican City",
    "Santa Sede",
    "Città del Vaticano",
    "Honduras",
    "Hong Kong",
    "Hong Kong SAR",
    "香港",
    "香港特別行政區",
    "Hungary",
    "Magyarország",
    // I
    "Iceland",
    "Ísland",
    "India",
    "भारत",
    "Bharat",
    "Hindustan",
    "Indonesia",
    "Iran",
    "Islamic Republic of Iran",
    "ایران",
    "Jomhuri-ye Eslami-ye Iran",
    "Iraq",
    "العراق",
    "Al Iraq",
    "Ireland",
    "Éire",
    "Isle of Man",
    "Mannin",
    "Ellan Vannin",
    "Israel",
    "ישראל",
    "إسرائيل",
    "Italy",
    "Italia",
    // J
    "Jamaica",
    "Japan",
    "日本",
    "Nippon",
    "Nihon",
    "Jersey",
    "Jordan",
    "الأردن",
    "Al Urdun",
    // K
    "Kazakhstan",
    "Қазақстан",
    "Qazaqstan",
    "Казахстан",
    "Kenya",
    "Kiribati",
    "North Korea",
    "DPRK",
    "Korea, Democratic People's Republic of",
    "조선민주주의인민공화국",
    "북한",
    "South Korea",
    "Republic of Korea",
    "Korea, Republic of",
    "대한민국",
    "한국",
    "Kuwait",
    "الكويت",
    "Kyrgyzstan",
    "Кыргызстан",
    "Kyrgyz Respublikasy",
    // L
    "Laos",
    "Lao People's Democratic Republic",
    "ລາວ",
    "Lao PDR",
    "Latvia",
    "Latvija",
    "Lebanon",
    "لبنان",
    "Liban",
    "Lesotho",
    "Liberia",
    "Libya",
    "ليبيا",
    "Liechtenstein",
    "Lithuania",
    "Lietuva",
    "Luxembourg",
    "Lëtzebuerg",
    "Luxemburg",
    // M
    "Macau",
    "Macao",
    "Macao SAR",
    "澳門",
    "澳门",
    "Madagascar",
    "Madagasikara",
    "Malawi",
    "Malaysia",
    "Maldives",
    "Dhivehi Raajje",
    "ދިވެހިރާއްޖެ",
    "Mali",
    "Malta",
    "Marshall Islands",
    "Aolepān Aorōkin M̧ajeļ",
    "Martinique",
    "Mauritania",
    "موريتانيا",
    "Mauritius",
    "Maurice",
    "Mayotte",
    "Mexico",
    "México",
    "Estados Unidos Mexicanos",
    "Micronesia",
    "Federated States of Micronesia",
    "Moldova",
    "Republic of Moldova",
    "Republica Moldova",
    "Monaco",
    "Mongolia",
    "Монгол Улс",
    "Монгол",
    "Montenegro",
    "Crna Gora",
    "Црна Гора",
    "Montserrat",
    "Morocco",
    "Maroc",
    "المغرب",
    "Al Maghrib",
    "Mozambique",
    "Moçambique",
    "Myanmar",
    "Burma",
    "မြန်မာ",
    // N
    "Namibia",
    "Nauru",
    "Naoero",
    "Nepal",
    "नेपाल",
    "Netherlands",
    "Nederland",
    "Holland",
    "New Caledonia",
    "Nouvelle-Calédonie",
    "New Zealand",
    "Aotearoa",
    "Nicaragua",
    "Niger",
    "Nigeria",
    "Niue",
    "Norfolk Island",
    "North Macedonia",
    "Macedonia",
    "Северна Македонија",
    "Severna Makedonija",
    "Northern Mariana Islands",
    "Norway",
    "Norge",
    "Noreg",
    // O
    "Oman",
    "عمان",
    "Uman",
    // P
    "Pakistan",
    "پاکستان",
    "Palau",
    "Belau",
    "Palestine",
    "State of Palestine",
    "Palestinian Territories",
    "فلسطين",
    "Filastin",
    "Panama",
    "Panamá",
    "Papua New Guinea",
    "Papua Niugini",
    "Paraguay",
    "Peru",
    "Perú",
    "Philippines",
    "The Philippines",
    "Pilipinas",
    "Filipinas",
    "Pitcairn",
    "Poland",
    "Polska",
    "Portugal",
    "Puerto Rico",
    // Q
    "Qatar",
    "قطر",
    // R
    "Reunion",
    "Réunion",
    "La Réunion",
    "Romania",
    "România",
    "Russia",
    "Russian Federation",
    "Россия",
    "Rossiyskaya Federatsiya",
    "Rwanda",
    // S
    "Saint Barthelemy",
    "Saint Barthélemy",
    "St Barthelemy",
    "St. Barthelemy",
    "St Barthélemy",
    "St. Barthélemy",
    "Saint Helena",
    "St Helena",
    "St. Helena",
    "Saint Kitts and Nevis",
    "St Kitts and Nevis",
    "St. Kitts and Nevis",
    "Saint Lucia",
    "St Lucia",
    "St. Lucia",
    "Saint Martin",
    "St Martin",
    "St. Martin",
    "Saint Pierre and Miquelon",
    "St Pierre and Miquelon",
    "St. Pierre and Miquelon",
    "Saint Vincent and the Grenadines",
    "St Vincent and the Grenadines",
    "St. Vincent and the Grenadines",
    "Samoa",
    "Sāmoa",
    "San Marino",
    "Sao Tome and Principe",
    "São Tomé and Príncipe",
    "Saudi Arabia",
    "المملكة العربية السعودية",
    "السعودية",
    "Al Saudiyah",
    "Senegal",
    "Sénégal",
    "Serbia",
    "Srbija",
    "Србија",
    "Seychelles",
    "Sierra Leone",
    "Singapore",
    "Singapura",
    "新加坡",
    "சிங்கப்பூர்",
    "Sint Maarten",
    "Slovakia",
    "Slovensko",
    "Slovenia",
    "Slovenija",
    "Solomon Islands",
    "Somalia",
    "Soomaaliya",
    "الصومال",
    "South Africa",
    "Suid-Afrika",
    "Mzansi",
    "South Georgia and the South Sandwich Islands",
    "South Sudan",
    "جنوب السودان",
    "Spain",
    "España",
    "Sri Lanka",
    "ශ්‍රී ලංකාව",
    "இலங்கை",
    "Sudan",
    "السودان",
    "Suriname",
    "Svalbard and Jan Mayen",
    "Sweden",
    "Sverige",
    "Switzerland",
    "Schweiz",
    "Suisse",
    "Svizzera",
    "Svizra",
    "Syria",
    "Syrian Arab Republic",
    "سوريا",
    "سورية",
    // T
    "Taiwan",
    "臺灣",
    "台灣",
    "台湾",
    "Republic of China",
    "ROC",
    "中華民國",
    "中华民国",
    "Tajikistan",
    "Тоҷикистон",
    "Tocikiston",
    "Tanzania",
    "United Republic of Tanzania",
    "Thailand",
    "ประเทศไทย",
    "Prathet Thai",
    "Timor-Leste",
    "East Timor",
    "Timor Leste",
    "Togo",
    "Tokelau",
    "Tonga",
    "Trinidad and Tobago",
    "Tunisia",
    "Tunisie",
    "تونس",
    "Turkey",
    "Türkiye",
    "Turkiye",
    "Turkmenistan",
    "Türkmenistan",
    "Turks and Caicos Islands",
    "Tuvalu",
    // U
    "Uganda",
    "Ukraine",
    "Україна",
    "Ukraina",
    "United Arab Emirates",
    "UAE",
    "U.A.E.",
    "الإمارات العربية المتحدة",
    "Al Imarat",
    "United Kingdom",
    "UK",
    "U.K.",
    "Great Britain",
    "Britain",
    "Britannia",
    "Royaume-Uni",
    "United States",
    "United States of America",
    "USA",
    "U.S.A.",
    "US",
    "U.S.",
    "America",
    "United States Minor Outlying Islands",
    "Uruguay",
    "Uzbekistan",
    "Oʻzbekiston",
    "Ўзбекистон",
    // V
    "Vanuatu",
    "Venezuela",
    "Bolivarian Republic of Venezuela",
    "Vietnam",
    "Viet Nam",
    "Việt Nam",
    "British Virgin Islands",
    "Virgin Islands, British",
    "US Virgin Islands",
    "U.S. Virgin Islands",
    "Virgin Islands, U.S.",
    // W
    "Wallis and Futuna",
    "Western Sahara",
    "الصحراء الغربية",
    // Y
    "Yemen",
    "اليمن",
    // Z
    "Zambia",
    "Zimbabwe",
];

static COUNTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    let mut names = COUNTRY_ALIASES
        .iter()
        .map(|s| regex::escape(s))
        .collect::<Vec<_>>();
    names.sort_by_key(|s| std::cmp::Reverse(s.len()));
    names.dedup();
    Regex::new(&format!(r"(?iu)^\s*(?:{})\.?\s*$", names.join("|"))).unwrap()
});

pub fn is_country_name(value: &str) -> bool {
    COUNTRY_RE.is_match(value)
}

#[derive(Debug, Clone)]
pub struct AddressMatch {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

struct Detector {
    street_address_re: Regex,
    street_before_number_re: Regex,
    street_line_re: Regex,
    street_before_number_line_re: Regex,
    po_box_re: Regex,
    special_address_re: Regex,
    cjk_address_re: Regex,
    cyrillic_address_re: Regex,
    arabic_address_re: Regex,
    devanagari_address_re: Regex,
    postal_code_re: Regex,
    unit_line_re: Regex,
    locality_line_re: Regex,
    country_line_re: Regex,
}

static DETECTOR: LazyLock<Detector> = LazyLock::new(Detector::build);

pub fn detect_addresses(text: &str) -> Vec<AddressMatch> {
    DETECTOR.detect(text)
}

impl Detector {
    fn build() -> Self {
        Self {
            street_address_re: build_street_address_re(),
            street_before_number_re: build_street_before_number_re(),
            street_line_re: build_street_line_re(),
            street_before_number_line_re: build_street_before_number_line_re(),
            po_box_re: build_po_box_re(),
            special_address_re: build_special_address_re(),
            cjk_address_re: build_cjk_re(),
            cyrillic_address_re: build_cyrillic_re(),
            arabic_address_re: build_arabic_re(),
            devanagari_address_re: build_devanagari_re(),
            postal_code_re: build_postal_code_re(),
            unit_line_re: build_unit_line_re(),
            locality_line_re: build_locality_line_re(),
            country_line_re: COUNTRY_RE.clone(),
        }
    }

    fn detect(&self, text: &str) -> Vec<AddressMatch> {
        let mut candidates = Vec::new();

        self.detect_multiline_blocks(text, &mut candidates);
        self.detect_regex_matches(text, &self.street_address_re, &mut candidates);
        self.detect_regex_matches(text, &self.street_before_number_re, &mut candidates);
        self.detect_regex_matches(text, &self.po_box_re, &mut candidates);
        self.detect_regex_matches(text, &self.special_address_re, &mut candidates);
        self.detect_regex_matches(text, &self.cjk_address_re, &mut candidates);
        self.detect_regex_matches(text, &self.cyrillic_address_re, &mut candidates);
        self.detect_regex_matches(text, &self.arabic_address_re, &mut candidates);
        self.detect_regex_matches(text, &self.devanagari_address_re, &mut candidates);

        merge_overlapping(text, candidates)
    }

    fn detect_regex_matches(&self, text: &str, regex: &Regex, candidates: &mut Vec<AddressMatch>) {
        for matched in regex.find_iter(text) {
            if self.already_covered(candidates, matched.start(), matched.end()) {
                continue;
            }
            candidates.push(AddressMatch {
                text: matched.as_str().to_string(),
                start: matched.start(),
                end: matched.end(),
            });
        }
    }

    fn already_covered(&self, candidates: &[AddressMatch], start: usize, end: usize) -> bool {
        candidates
            .iter()
            .any(|candidate| candidate.start <= start && candidate.end >= end)
    }

    fn detect_multiline_blocks(&self, text: &str, candidates: &mut Vec<AddressMatch>) {
        let lines = collect_lines(text);

        for index in 0..lines.len() {
            let line = &lines[index];
            let trimmed = line.text.trim();
            if trimmed.is_empty() {
                continue;
            }

            let matched = self.street_line_re.find(trimmed);
            let matched = matched.filter(|m| covers_trimmed_line(trimmed, m.start(), m.end()));

            let matched = matched.or_else(|| {
                let m = self.street_before_number_line_re.find(trimmed)?;
                if covers_street_line(trimmed, m.start(), m.end()) {
                    Some(m)
                } else {
                    None
                }
            });

            let Some(_core_match) = matched else {
                continue;
            };

            let mut start_line = index;
            let mut end_line = index;

            if index > 0 {
                let previous = lines[index - 1].text.trim();
                if self.unit_line_re.is_match(previous) && !self.is_locality_line(previous) {
                    start_line = index - 1;
                }
            }

            if index > 1 && start_line == index {
                let prev1 = lines[index - 1].text.trim();
                let prev2 = lines[index - 2].text.trim();
                if self.unit_line_re.is_match(prev2)
                    && !self.is_locality_line(prev2)
                    && !self.is_locality_line(prev1)
                {
                    start_line = index - 2;
                }
            }

            let mut extra_locality_lines = 0usize;
            let mut cursor = index + 1;
            while cursor < lines.len() && extra_locality_lines < 2 {
                let next = lines[cursor].text.trim();
                if next.is_empty() {
                    break;
                }
                if self.is_locality_line(next) {
                    end_line = cursor;
                    extra_locality_lines += 1;
                    cursor += 1;
                    continue;
                }
                if next.len() <= 8
                    && next
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == '-' || c == ' ')
                {
                    end_line = cursor;
                    extra_locality_lines += 1;
                    cursor += 1;
                    continue;
                }
                break;
            }

            if start_line == index && end_line == index {
                continue;
            }

            let start = lines[start_line].start;
            let end = lines[end_line].end;
            if self.already_covered(candidates, start, end) {
                continue;
            }

            candidates.push(AddressMatch {
                text: text[start..end].to_string(),
                start,
                end,
            });
        }
    }

    fn is_locality_line(&self, line: &str) -> bool {
        self.country_line_re.is_match(line)
            || self.postal_code_re.is_match(line)
            || self.locality_line_re.is_match(line)
    }
}

#[derive(Debug, Clone)]
struct LineSpan<'a> {
    start: usize,
    end: usize,
    text: &'a str,
}

fn collect_lines(text: &str) -> Vec<LineSpan<'_>> {
    let mut lines = Vec::new();
    let mut start = 0usize;

    for (index, ch) in text.char_indices() {
        if ch == '\n' {
            lines.push(LineSpan {
                start,
                end: index,
                text: &text[start..index],
            });
            start = index + 1;
        }
    }

    if start <= text.len() {
        lines.push(LineSpan {
            start,
            end: text.len(),
            text: &text[start..],
        });
    }

    lines
}

fn covers_trimmed_line(line: &str, start: usize, end: usize) -> bool {
    if line.is_empty() {
        return false;
    }
    let prefix =
        line[..start].trim_matches(|ch: char| ch.is_ascii_punctuation() || ch.is_whitespace());
    let suffix =
        line[end..].trim_matches(|ch: char| ch.is_ascii_punctuation() || ch.is_whitespace());
    prefix.is_empty() && suffix.is_empty()
}

fn covers_street_line(line: &str, start: usize, end: usize) -> bool {
    if line.is_empty() {
        return false;
    }
    let prefix =
        line[..start].trim_matches(|ch: char| ch.is_ascii_punctuation() || ch.is_whitespace());
    if !prefix.is_empty() {
        return false;
    }
    let suffix =
        line[end..].trim_matches(|ch: char| ch.is_ascii_punctuation() || ch.is_whitespace());
    if suffix.is_empty() {
        return true;
    }
    let trimmed =
        suffix.trim_start_matches(|ch: char| ch == ',' || ch == ';' || ch.is_whitespace());
    if trimmed.len() <= 40 && trimmed.chars().any(|c| c.is_alphabetic()) {
        return true;
    }
    false
}

fn build_street_address_re() -> Regex {
    let kw = street_keyword_pattern();
    let cw = "[A-Z\\u00C0-\\u024F][A-Za-z\\u00C0-\\u024F'.-]*";
    Regex::new(&format!(
        r"(?ix)
        \b
        (?:
            (?:apt|apartment|flat|suite|ste|unit|room|rm)\.?\s+[A-Za-z0-9-]+\s*,\s*
        )?
        (?:no\.?\s*|\#\s*)?
        \d{{1,5}}(?:[A-Za-z]|½|/\d{{1,5}}[A-Za-z]?|-\d{{1,5}}[A-Za-z]?)?
        \s+
        (?:[A-Za-z0-9\u00C0-\u024F][A-Za-z0-9\u00C0-\u024F'.-]*\s+){{0,6}}
        (?:{kw})
        \b
        (?:
            \s+(?:(?:apt|apartment|flat|suite|ste|unit|room|rm|floor|fl)\.?\s+[A-Za-z0-9-]+)
            |
            \s+[A-Za-z\u00C0-\u024F]+(?:[\s'-][A-Za-z\u00C0-\u024F]+)*(?:\s+(?:apt|apartment|flat|suite|ste|unit|room|rm|floor|fl)\.?\s+[A-Za-z0-9-]+)?
        )?
        (?:,\s*{cw}(?:\s+{cw}){{0,3}})?
        (?:[,\s]+[A-Z]{{2,3}})?
        (?:\s+\d{{3,6}}(?:-\d{{3,4}})?)?
        (?:,\s*(?-i:[A-Z])[A-Za-z]+(?:\s+(?-i:[A-Z])[A-Za-z]+){{0,3}})?
        ",
        kw = kw,
        cw = cw,
    ))
    .expect("valid street address regex")
}

fn build_street_before_number_re() -> Regex {
    let standalone = street_keyword_pattern();
    let compound = street_keyword_compound_pattern();
    let word = r"[A-Za-z\u00C0-\u024F]+(?:['-][A-Za-z\u00C0-\u024F]+)*";
    let particles = r"(?:de|la|le|l'|der|den|van|von|del|della|das|des|du|di|da|do|dos|das|y|e|i|o|a|de las|de los|de la|d')";
    Regex::new(&format!(
        r"(?ix)
        \b
        (?:
            (?:{standalone})
            |
            [A-Za-z\u00C0-\u024F]*?(?:{compound})
            |
            [A-Za-z\u00C0-\u024F]+(?:\s+[A-Za-z\u00C0-\u024F]+)*?\s+(?:{compound})
        )
        \b
        (?:
            \s+{word}
            (?:
                \s+{particles}
                \s+{word}
            )?
        ){{0,2}}
        \s+
        \d{{1,5}}(?:[A-Za-z]|½|/\d{{1,5}}[A-Za-z]?|-\d{{1,5}}[A-Za-z]?)?
        (?:
            ,\s*\d*[\s.]*(?:og|tv|th|links|rechts|m\.|lv\.|sal|et|floor|andar|piso|esq|dto|etage|wohnung|lh|bl|sc|ap|etaj|sect|bloc|°|º)
            [A-Za-z0-9\s.]*
        )?
        (?:,\s*\d{{4,5}}\s+{word})?
        (?:\s+\d{{4,5}}(?:-\d{{4}}|\s*\d{{3}})?)?
        (?:,\s*(?-i:[A-Z])[A-Za-z]+(?:\s+(?-i:[A-Z])[A-Za-z]+){{0,3}})?
        ",
        standalone = standalone,
        compound = compound,
        word = word,
        particles = particles,
    ))
    .expect("valid street-before-number regex")
}

fn build_street_line_re() -> Regex {
    let keywords = street_keyword_pattern();
    Regex::new(&format!(
        r"(?ix)
        \b
        (?:no\.?\s*|\#\s*)?
        \d{{1,5}}(?:[A-Za-z]|½|/\d{{1,5}}[A-Za-z]?|-\d{{1,5}}[A-Za-z]?)?
        \s+
        (?:[A-Za-z0-9\u00C0-\u024F][A-Za-z0-9\u00C0-\u024F'.-]*\s+){{0,6}}
        (?:{})
        \b
        (?:\s+(?:apt|apartment|flat|suite|ste|unit|room|rm|floor|fl)\.?\s+[A-Za-z0-9-]+)?
        ",
        keywords
    ))
    .expect("valid street line regex")
}

fn build_street_before_number_line_re() -> Regex {
    let standalone = street_keyword_pattern();
    let compound = street_keyword_compound_pattern();
    let word = r"[A-Za-z\u00C0-\u024F]+(?:['-][A-Za-z\u00C0-\u024F]+)*";
    let particles = r"(?:de|la|le|l'|der|den|van|von|del|della|das|des|du|di|da|do|dos|das|y|e|i|o|a|de las|de los|de la|d')";
    Regex::new(&format!(
        r"(?ix)
        \b
        (?:
            (?:{standalone})
            |
            [A-Za-z\u00C0-\u024F]*?(?:{compound})
        )
        \b
        (?:
            \s+{word}
            (?:
                \s+{particles}
                \s+{word}
            )?
        ){{0,2}}
        \s+
        \d{{1,5}}(?:[A-Za-z]|½|/\d{{1,5}}[A-Za-z]?|-\d{{1,5}}[A-Za-z]?)?
        \b
        ",
        standalone = standalone,
        compound = compound,
        word = word,
        particles = particles,
    ))
    .expect("valid street before number line regex")
}

fn build_special_address_re() -> Regex {
    Regex::new(
        r"(?ix)
        \b
        (?:
            House\s+(?:No\.?\s*)?\d{1,4}(?:,\s*(?:Street|Road|Block)\s+\d{1,4})?
            |
            (?:No\.?\s*|Lot\s+)?\d{1,4}\s*,\s*(?:Jalan|Lane|Road|Street)\s+.+
            (?:\s+\d{4,6})?
            |
            Calle\s+\d{1,4}\s*#\s*\d{1,3}(?:-\d{1,3})?
            (?:,\s*(?-i:[A-Z])[A-Za-z]+(?:[\s.-](?-i:[A-Z])[A-Za-z]+)*)?
            (?:\s+\d{4,6})?
            |
            (?:Jalan|Jl\.?)\s+\S+(?:\s+\S+){0,3}\s+(?:No\.?\s*)?\d{1,4}
            (?:,\s*\S+(?:\s+\S+)*)?
            (?:\s+\d{4,6})?
            |
            No\.?\s*\d{1,4}(?:/\d{1,4})?
            (?:\s*,\s*(?-i:[A-Z])[A-Za-z]+(?:[\s-](?-i:[A-Z])[A-Za-z]+)*)?
            (?:\s+\d{4,5})?
            |
            \d{1,4}/[A-Za-z]\s+
            (?:[A-Za-z]+(?:\s+[A-Za-z]+){0,3})
            \s+(?:Road|Street|Lane|Avenue)
            (?:\s+\d{4,5})?
        )
        \b
        ",
    )
    .expect("valid special address regex")
}

fn street_keyword_pattern() -> String {
    STREET_KEYWORDS
        .iter()
        .map(|keyword| regex::escape(keyword))
        .collect::<Vec<_>>()
        .join("|")
}

fn street_keyword_compound_pattern() -> String {
    STREET_KEYWORDS_COMPOUND
        .iter()
        .map(|keyword| regex::escape(keyword))
        .collect::<Vec<_>>()
        .join("|")
}

/// Street keywords that commonly appear as compound suffixes (e.g., Hauptstraße, Sternengasse, Mannerheimintie).
/// These can appear embedded at the end of a word. For the street-before-number pattern,
/// they are preceded by [A-Za-z\u00C0-\u024F]*? to capture compound prefixes.
const STREET_KEYWORDS_COMPOUND: &[&str] = &[
    "straße",
    "strasse",
    "gasse",
    "weg",
    "tie",
    "gade",
    "vej",
    "gracht",
    "dreef",
    "steeg",
    "pad",
    "laan",
    "kade",
    "singel",
    "strada",
    "gatan",
    "gata",
    "vägen",
    "väg",
    "allén",
    "alle",
    "katu",
    "kaari",
    "polku",
    "yolu",
    "gang",
    "barabara",
    "mtaa",
    "plateia",
    "terrace",
    "terr",
    "grove",
    "platz",
    "ring",
    "largo",
    "torg",
    "plads",
    "corso",
    "vicolo",
    "contrada",
    "bulevardul",
    "bulvar",
    "prospekt",
    "pereulok",
    "naberezhnaya",
];

const STREET_KEYWORDS: &[&str] = &[
    "street",
    "st",
    "avenue",
    "ave",
    "road",
    "rd",
    "boulevard",
    "blvd",
    "drive",
    "dr",
    "lane",
    "ln",
    "court",
    "ct",
    "place",
    "pl",
    "circle",
    "crescent",
    "way",
    "close",
    "terrace",
    "terr",
    "grove",
    "square",
    "alley",
    "highway",
    "hwy",
    "parkway",
    "pkwy",
    "trail",
    "trl",
    "walk",
    "gate",
    "straße",
    "strasse",
    "str",
    "gasse",
    "weg",
    "allee",
    "platz",
    "ring",
    "rue",
    "allée",
    "impasse",
    "voie",
    "chemin",
    "route",
    "quai",
    "résidence",
    "residence",
    "cité",
    "cite",
    "calle",
    "avenida",
    "carrera",
    "cra",
    "carretera",
    "camino",
    "paseo",
    "rua",
    "estrada",
    "travessa",
    "praça",
    "praca",
    "alameda",
    "calzada",
    "pasaje",
    "vía",
    "via",
    "viale",
    "corso",
    "piazza",
    "vicolo",
    "largo",
    "strada",
    "contrada",
    "straat",
    "laan",
    "plein",
    "gracht",
    "singel",
    "kade",
    "dreef",
    "steeg",
    "pad",
    "ulica",
    "ul",
    "aleja",
    "al",
    "plac",
    "droga",
    "szosa",
    "ulice",
    "náměstí",
    "nám",
    "třída",
    "třida",
    "utca",
    "út",
    "tér",
    "körút",
    "sétány",
    "bulevardul",
    "bd",
    "aleea",
    "piata",
    "gatan",
    "gata",
    "vägen",
    "väg",
    "torget",
    "torg",
    "allén",
    "alle",
    "gade",
    "vej",
    "plads",
    "katu",
    "tie",
    "kaari",
    "polku",
    "ulitsa",
    "prospekt",
    "pereulok",
    "bulvar",
    "naberezhnaya",
    "cadde",
    "cad",
    "sokak",
    "sok",
    "bulvarı",
    "bulvari",
    "yolu",
    "jalan",
    "jl",
    "gang",
    "barabara",
    "mtaa",
    "odos",
    "leoforos",
    "plateia",
    "soi",
    "moo",
    "barangay",
    "brgy",
    "avenue",
    "agence",
    "allées",
    "angle",
    "autoroute",
    "bretelle",
    "carrefour",
    "chaussée",
    "domaine",
    "esplanade",
    "faubourg",
    "hameau",
    "jonction",
    "levée",
    "lotissement",
    "montee",
    "parc",
    "passage",
    "perif",
    "promenade",
    "rocade",
    "sentier",
    "sortie",
    "tour",
    "vieux",
    "villa",
    "ağıl",
    "bağ",
    "belde",
    "bucak",
    "çıkmaz",
    "çıkmazı",
    "deniz",
    "dere",
    "düz",
    "geçit",
    "göl",
    "harman",
    "ışık",
    "kale",
    "kavşak",
    "kaya",
    "kır",
    "kışla",
    "köşk",
    "küme",
    "liman",
    "mahalle",
    "mescit",
    "meydan",
    "oba",
    "ocak",
    "oğul",
    "orman",
    "ova",
    "ören",
    "pınar",
    "sahil",
    "saray",
    "seki",
    "sel",
    "sıra",
    "site",
    "şehit",
    "tepe",
    "yamaç",
    "yayla",
    "yurt",
    "zhùzhái qū",
    "xiǎoqū",
    "lù",
    "jiē",
    "hútong",
];

fn build_postal_code_re() -> Regex {
    Regex::new(
        r"(?ix)
        \b(
            \d{5}(?:-\d{4})?
            |
            [A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}
            |
            \d{3}-\d{4}
            |
            \d{4}
            |
            \d{6}
            |
            \d{5}-\d{3}
            |
            \d{4}-\d{3}
            |
            \d{2}-\d{3}
            |
            [A-Z]\d{3}[A-Z]{3}
        )\b
        ",
    )
    .expect("valid postal code regex")
}

fn build_unit_line_re() -> Regex {
    Regex::new(
        r"(?ix)
        ^
        (?:
            (?:apt|apartment|flat|suite|ste|unit|room|rm|floor|fl|building|bldg|bâtiment|bât|appartement|app|apto|dpto|dept|torre|tor|résidence|residence|condomínio|cond|villa|house|lot|block|bloc|bl|scara|sc|etaj|levél|lh|sect|sector|wohnung)\.?\s+\S+
            (?:,\s*.+)?
            |
            [\p{Lu}\p{Lt}][\p{L}\p{N}'.-]*(?:\s+[\p{Lu}\p{Lt}][\p{L}\p{N}'.-]*){0,4}
        )
        $
        ",
    )
    .expect("valid unit line regex")
}

fn build_locality_line_re() -> Regex {
    Regex::new(
        r"(?ix)
        ^
        \p{L}+(?:[\s'.-]\p{L}+)*
        (?:
            (?:,\s*|[\s-]+)[A-Z]{2,3}
        )?
        (?:
            \s+
            (?:
                \d{4,6}(?:-\d{3,4})?
                |
                [A-Z]\d[A-Z]\s*\d[A-Z]{2}
                |
                [A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}
            )
        )?
        $
        ",
    )
    .expect("valid locality line regex")
}

fn build_cjk_re() -> Regex {
    Regex::new(
        r"(?:〒?[0-9]{3}-[0-9]{4}\s*)?[\u4E00-\u9FFF\u3400-\u4DBF][\u4E00-\u9FFF\u3400-\u4DBF0-9\-\s]*(?:省|市|区|县|縣|町|村|番地|号|號|都|道|府|丁目|番|巷|弄)[\u4E00-\u9FFF\u3400-\u4DBF0-9\-\s]*(?:市|区|县|縣|町|村|番地|号|號|路|街|丁目|番|巷|弄|[0-9]+号|[0-9]+番)",
    )
    .expect("valid cjk address regex")
}

fn build_cyrillic_re() -> Regex {
    Regex::new(
        r"(?i)(?:улица|ул\.|проспект|просп\.|пр\.|переулок|пер\.|бульвар|бул\.|набережная|наб\.|площадь|пл\.|шоссе|вулиця|вул\.|провулок|пров\.)\s*[\u0400-\u04FF\u0027\-\s]+,?\s*[дд\.]?\s*[0-9]+(?:[а-яёА-ЯЁ]|/[0-9]+)?",
    )
    .expect("valid cyrillic address regex")
}

fn build_arabic_re() -> Regex {
    Regex::new(
        r"[\u0600-\u06FF\u0750-\u077F]+\s*(?:شارع|حي|طريق|ميدان|زقاق|درب|ش\.|مدينة|حارة)\s*[\u0600-\u06FF\u0750-\u077F\s0-9،,]+",
    )
    .expect("valid arabic address regex")
}

fn build_devanagari_re() -> Regex {
    Regex::new(
        r"[\u0900-\u097F]+\s*(?:मार्ग|नगर|गली|रोड|कॉलोनी|बाज़ार|बाजार|चौक|विहार)\s*[\u0900-\u097F\s,0-9]*",
    )
    .expect("valid devanagari address regex")
}

fn build_po_box_re() -> Regex {
    Regex::new(
        r"(?ix)
        \b
        (?:
            P\.?\s*O\.?\s*Box |
            GPO\s+Box |
            Locked\s+Bag |
            Private\s+Bag |
            Postfach |
            Case\s+Postale |
            Bo[iî]te\s+Postale |
            BP |
            CP |
            Casilla\s+de\s+Correo |
            Apartado\s+(?:de\s+Correos?)? |
            Caixa\s+Postal |
            صندوق\s+بريد |
            PSC\s+\d+\s+Box\s+\d+ |
            Unit\s+\d+\s+Box\s+\d+
        )
        \s*[\d-]+(?:\s+[A-Z0-9]+)?
        (?:,\s*(?-i:[A-Z])[A-Za-z]+(?:[ -](?-i:[A-Z])[A-Za-z]+){0,3})?
        (?:,\s*(?-i:[A-Z]){2,3})?
        (?:\s+\d{4,5}(?:-\d{4}|\s*\d{3})?)?
        ",
    )
    .expect("valid po box regex")
}

fn merge_overlapping(text: &str, mut matches: Vec<AddressMatch>) -> Vec<AddressMatch> {
    if matches.is_empty() {
        return matches;
    }

    matches.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then((right.end - right.start).cmp(&(left.end - left.start)))
    });

    let mut merged: Vec<AddressMatch> = Vec::new();

    for matched in matches {
        if let Some(last) = merged.last_mut()
            && matched.start <= last.end
        {
            if matched.end > last.end {
                last.end = matched.end;
                last.text = text[last.start..last.end].to_string();
            }
            continue;
        }

        merged.push(matched);
    }

    merged
}
