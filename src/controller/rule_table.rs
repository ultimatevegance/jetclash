use super::Rule;
use serde::{Deserialize, Deserializer, de};

// The controller also sends per-rule statistics. Store only the three fields
// the inspector needs, without three heap allocations per retained row.
const MAX_ROWS: usize = 2 * 1024 * 1024;
const MAX_TEXT: usize = 32 * 1024 * 1024;

#[derive(Default)]
pub struct RuleTable {
    text: String,
    // UTF-8 end offsets for type, payload and policy. The previous row ends
    // exactly where this row starts. MAX_TEXT fits in a u32.
    ends: Vec<[u32; 3]>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleView<'a> {
    pub kind: &'a str,
    pub payload: &'a str,
    pub target: &'a str,
}

impl RuleTable {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<RuleView<'_>> {
        let &[kind, payload, target] = self.ends.get(index)?;
        let start = if index == 0 {
            0
        } else {
            self.ends[index - 1][2]
        };
        Some(RuleView {
            kind: &self.text[start as usize..kind as usize],
            payload: &self.text[kind as usize..payload as usize],
            target: &self.text[payload as usize..target as usize],
        })
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = RuleView<'_>> + DoubleEndedIterator {
        (0..self.len()).map(|i| self.get(i).expect("index within immutable table"))
    }

    fn push(&mut self, row: &Rule, rows: usize, text: usize) -> Result<(), &'static str> {
        let size = row.kind.len() + row.payload.len() + row.target.len();
        if self.len() >= rows || size > text.saturating_sub(self.text.len()) {
            return Err("Rule display budget exceeded");
        }
        let offsets = [&row.kind, &row.payload, &row.target].map(|field| {
            self.text.push_str(field);
            self.text.len() as u32
        });
        self.ends.push(offsets);
        Ok(())
    }
}

impl<'de> Deserialize<'de> for RuleTable {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Rows;

        impl<'de> de::Visitor<'de> for Rows {
            type Value = RuleTable;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a controller rule array")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut rows: A) -> Result<RuleTable, A::Error> {
                let mut table = RuleTable::default();
                while let Some(row) = rows.next_element::<Rule>()? {
                    table
                        .push(&row, MAX_ROWS, MAX_TEXT)
                        .map_err(de::Error::custom)?;
                }
                Ok(table)
            }
        }

        de.deserialize_seq(Rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_rules_preserve_empty_payloads_utf8_and_absolute_indices() {
        let table: RuleTable = serde_json::from_str(
            r#"[{"type":"Domain","payload":"例子.test","proxy":"香港"},
                {"type":"Match","proxy":"🚀","extra":{"hitCount":45}},
                {"kind":"Future","payload":"未知","target":"DIRECT"}]"#,
        )
        .unwrap();
        let first = table.get(0).unwrap();
        assert_eq!(
            (first.kind, first.payload, first.target),
            ("Domain", "例子.test", "香港")
        );
        assert_eq!(
            table.get(1),
            Some(RuleView {
                kind: "Match",
                payload: "",
                target: "🚀"
            })
        );
        assert_eq!(table.iter().next_back().unwrap().payload, "未知");
        assert_eq!(table.get(usize::MAX), None);
        assert_eq!(table.ends.len() * size_of::<[u32; 3]>(), 36);
        assert!(serde_json::from_str::<RuleTable>(r#"[{"type":"Match"}]"#).is_err());
    }

    #[test]
    fn rule_budget_is_atomic_and_counts_utf8_bytes_and_rows() {
        let row = Rule {
            kind: "a".into(),
            payload: String::new(),
            target: "界".into(),
        };
        let mut table = RuleTable::default();
        assert!(table.push(&row, 1, 3).is_err());
        assert!(table.is_empty());
        table.push(&row, 1, 4).unwrap();
        assert!(table.push(&row, 2, 7).is_err());
        assert!(table.push(&row, 1, 8).is_err());
        assert_eq!(table.len(), 1);
        assert_eq!(table.text, "a界");
        assert_eq!(table.get(0).unwrap().target, "界");
    }
}
