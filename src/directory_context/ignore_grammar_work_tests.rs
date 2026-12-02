use super::*;

#[test]
fn class_items_are_fully_charged_even_on_first_match() {
    for (pattern, path, excluded, expected) in [
        ("[a]", "a", true, 4),
        ("[abc]", "a", true, 6),
        ("[abc]", "c", true, 6),
        ("[abc]", "z", false, 6),
        ("[a-c]", "b", true, 4),
        ("[^abc]", "a", false, 6),
        ("[^abc]", "z", true, 6),
    ] {
        let mut ignore = Ignore::parse(pattern.as_bytes()).unwrap();
        let (actual, state) = ignore.classify(path, &[]).unwrap();
        assert_eq!(actual, excluded, "{pattern:?}, {path:?}");
        assert_eq!(state, [excluded], "{pattern:?}, {path:?}");
        assert_eq!(ignore.work, expected, "{pattern:?}, {path:?}");
    }
}

#[test]
fn class_work_limit_is_inclusive_for_the_same_valid_pattern() {
    let mut at_limit = Ignore::parse(b"[a]").unwrap();
    at_limit.work = MAX_WORK - 4;
    assert_eq!(at_limit.classify("a", &[]).unwrap(), (true, vec![true]));
    assert_eq!(at_limit.work, MAX_WORK);

    let mut over_limit = Ignore::parse(b"[a]").unwrap();
    over_limit.work = MAX_WORK - 3;
    assert!(matches!(
        over_limit.classify("a", &[]),
        Err(Error::ResponseTooLarge)
    ));
    assert!(over_limit.work <= MAX_WORK);
}

#[test]
fn wildcard_reachable_cells_charge_all_items_and_unreachable_cells_do_not() {
    // The star makes all three scalar positions reachable: 1 rule visit,
    // 4 star cells, 4 class cells, and 3 items at each of 3 positions.
    for (path, excluded) in [("aaa", true), ("bbb", true), ("zzz", false)] {
        let mut ignore = Ignore::parse(b"*[abc]").unwrap();
        assert_eq!(
            ignore.classify(path, &[]).unwrap(),
            (excluded, vec![excluded])
        );
        assert_eq!(ignore.work, 18, "{path}");
    }
    let mut empty = Ignore::parse(b"*[abc]").unwrap();
    assert_eq!(empty.classify("", &[]).unwrap(), (false, vec![false]));
    assert_eq!(empty.work, 3); // rule and one cell for each token; no scalar

    let mut unreachable = Ignore::parse(b"z[abc]").unwrap();
    assert_eq!(
        unreachable.classify("aa", &[]).unwrap(),
        (false, vec![false])
    );
    assert_eq!(unreachable.work, 7); // rule plus three cells per token
}

#[test]
fn long_paths_and_many_item_classes_charge_reachable_cells() {
    // All class items are distinct singletons; first item matches immediately.
    let pattern = "*[abcdefghijklmnopqrstuvwxyz]";
    let path = "a".repeat(1024);
    let mut ignore = Ignore::parse(pattern.as_bytes()).unwrap();
    assert_eq!(ignore.classify(&path, &[]).unwrap(), (true, vec![true]));
    assert_eq!(ignore.work, 1 + 2 * 1025 + 26 * 1024);

    let path = "0".repeat(1024);
    let before = ignore.work;
    assert_eq!(ignore.classify(&path, &[]).unwrap(), (false, vec![false]));
    assert_eq!(ignore.work - before, 1 + 2 * 1025 + 26 * 1024);
}

#[test]
fn class_work_is_shared_across_rules_paths_and_parent_fallback() {
    let mut rules = Ignore::parse(b"[abc]\n![abc]\n[abc]").unwrap();
    assert_eq!(rules.classify("a", &[]).unwrap(), (true, vec![true; 3]));
    assert_eq!(rules.work, 18);
    // Both positive rules evaluate; the intervening negation is skipped.
    assert_eq!(rules.classify("z", &[]).unwrap(), (false, vec![false; 3]));
    assert_eq!(rules.work, 31);

    let mut fallback = Ignore::parse(b"[abc]").unwrap();
    assert_eq!(fallback.classify("a/x", &[]).unwrap(), (true, vec![true]));
    // rule + four cells + three items, then ancestor visit + two cells + three items
    assert_eq!(fallback.work, 14);
    let before = fallback.work;
    assert_eq!(
        fallback.classify("a/x/y", &[true]).unwrap(),
        (true, vec![true])
    );
    assert_eq!(fallback.work - before, 1); // inherited match avoids re-evaluation

    let mut bounded = Ignore::parse(b"[abc]").unwrap();
    bounded.work = MAX_WORK - 14;
    assert_eq!(bounded.classify("a/x", &[]).unwrap(), (true, vec![true]));
    assert_eq!(bounded.work, MAX_WORK);
    let mut too_small = Ignore::parse(b"[abc]").unwrap();
    too_small.work = MAX_WORK - 13;
    assert!(matches!(
        too_small.classify("a/x", &[]),
        Err(Error::ResponseTooLarge)
    ));
}
