use super::*;

fn parsed(input: &str, start: usize) -> (CharacterClass, usize) {
    match parse(&input.chars().collect::<Vec<_>>(), start) {
        Ok(result) => result,
        Err(_) => panic!("expected valid synthetic class: {input:?}"),
    }
}

#[test]
fn literals_ranges_indices_and_cost() {
    let (class, next) = parsed("prefix[ab-dΩ-Ϋ]suffix", 6);
    assert_eq!(next, 15);
    assert_eq!(class.cost(), 3);
    for c in ['a', 'b', 'c', 'd', 'Ω', 'Ϊ', 'Ϋ'] {
        assert!(class.matches(c), "{c:?}");
    }
    for c in ['`', 'e', 'Ψ', 'ά'] {
        assert!(!class.matches(c), "{c:?}");
    }
}

#[test]
fn negation_later_caret_and_separator_membership() {
    let (class, next) = parsed("[^a^]", 0);
    assert_eq!(next, 5);
    assert_eq!(class.cost(), 2);
    assert!(!class.matches('a'));
    assert!(!class.matches('^'));
    assert!(class.matches('/'));
    assert!(class.matches('é'));

    let (class, _) = parsed("[.-0]", 0);
    assert_eq!(class.cost(), 1);
    for c in ['.', '/', '0'] {
        assert!(class.matches(c));
    }
    assert!(!class.matches('-'));
    assert!(!class.matches('1'));
}

#[test]
fn escaped_items_and_range_endpoints() {
    let (class, next) = parsed(r"x[\-\]\[\^\\\ \#\!\*\?\.]y", 1);
    assert_eq!(next, 25);
    assert_eq!(class.cost(), 11);
    for c in ['-', ']', '[', '^', '\\', ' ', '#', '!', '*', '?', '.'] {
        assert!(class.matches(c), "{c:?}");
    }
    assert!(!class.matches('a'));

    let (class, _) = parsed(r"[\--0]", 0);
    assert_eq!(class.cost(), 1);
    for c in ['-', '.', '/', '0'] {
        assert!(class.matches(c));
    }
    let (class, _) = parsed(r"[\[-\^]", 0);
    assert_eq!(class.cost(), 1);
    for c in ['[', '\\', ']', '^'] {
        assert!(class.matches(c));
    }
    assert!(!class.matches('_'));
}

#[test]
fn malformed_and_unsupported_classes_fail_closed() {
    let cases = [
        "[]",
        "[^]",
        "[a",
        "[a-]",
        "[-a]",
        "[z-a]",
        "[a-b-c]",
        "[[",
        "[[]",
        "[a*]",
        "[a?]",
        "[/]",
        r"[\/]",
        "[[:digit:]]",
        "[[:^digit:]]",
        r"[\d]",
        r"[\pL]",
        r"[\n]",
        r"[\0]",
        r"[\x41]",
        r"[\Q]",
        "[\\é]",
        "[\\\t]",
        "[\\\0]",
        "[\\\u{7f}]",
        "[\\",
        "[\u{feff}]",
        "not-a-class",
    ];
    for input in cases {
        let chars = input.chars().collect::<Vec<_>>();
        assert!(
            matches!(parse(&chars, 0), Err(Error::InvalidConfig)),
            "{input:?}"
        );
    }
}
