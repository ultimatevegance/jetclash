use super::Service;

// Snapshot checked 2026-12-29. This describes the observed edge region only.
// https://www.anthropic.com/legal/supported-regions
// https://help.openai.com/en/articles/7947663-chatgpt-supported-countries
const BOTH: &str = "
AD AE AG AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BN BO BR BS BT BW BZ CA CD CF CG CH CI CL CM
CO CR CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FM FR GA GB GD GE GH GM GN GQ GR GT GW GY HN
HR HT HU ID IE IL IN IQ IS IT JM JO JP KE KG KH KI KM KN KR KW KZ LA LB LC LI LK LR LS LT LU LV LY MA
MC MD ME MG MH MK ML MN MR MT MU MV MW MX MY MZ NA NE NG NI NL NO NP NR NZ OM PA PE PG PH PK PL PS PT
PW PY QA RO RS RW SA SB SC SD SE SG SI SK SL SM SN SO SR SS ST SV SZ TD TG TH TJ TL TM TN TO TR TT TV
TW TZ UA UG US UY UZ VA VC VN VU WS ZA ZM ZW";
const OPENAI_EXTRA: &str = "AF AW AX BL BM FO GF GL GP KY MF MM MQ NC PF PM RE SH SJ TF WF YE YT";
// Anthropic also includes dependencies of listed countries.
const ANTHROPIC_TERRITORIES: &str = "AI AS AW AX BL BM BQ BV CC CK CW CX FK FO GF GG GI GL GP GS GU HM IM IO JE KY MF MP MQ MS NC NF NU PF PM PN PR RE SH SJ SX TC TF TK UM VG VI WF YT";

pub(super) fn country(raw: &str) -> Option<String> {
    let code = raw.trim().to_ascii_uppercase();
    (code.len() == 2
        && code.bytes().all(|b| b.is_ascii_uppercase())
        && !matches!(code.as_str(), "XX" | "ZZ"))
    .then_some(code)
}

pub(super) fn listed(service: Service, code: &str) -> Option<bool> {
    // Both lists qualify Ukraine. A country code alone cannot decide eligibility.
    if code == "UA" {
        return None;
    }
    let extra = match service {
        Service::Claude => ANTHROPIC_TERRITORIES,
        Service::ChatGpt => OPENAI_EXTRA,
    };
    Some(
        BOTH.split_whitespace()
            .chain(extra.split_whitespace())
            .any(|c| c == code),
    )
}
