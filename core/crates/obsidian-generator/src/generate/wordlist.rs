use std::sync::OnceLock;

pub const WORDLIST_LEN: usize = 7776;
pub(crate) const LONGEST_WORD_LEN: usize = 9;

pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let words: Vec<&str> = include_str!("../../wordlist/eff_large_wordlist.txt")
            .lines()
            .map(|line| {
                line.split_once('\t')
                    .expect("each line is dice roll, tab, word")
                    .1
            })
            .collect();
        assert_eq!(
            words.len(),
            WORDLIST_LEN,
            "the EFF large wordlist has 7776 words"
        );
        words
    })
}
