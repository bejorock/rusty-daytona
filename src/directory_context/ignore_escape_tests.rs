use super::*;

#[test]
fn ascii_escape_grammar_is_exact_and_indices_are_absolute() {
    for byte in 0_u8..=127 {
        let value = char::from(byte);
        let chars = ['x', '\\', value, 'z'];
        let result = parse(&chars, 1);
        let allowed = value != '/' && (value == ' ' || value.is_ascii_punctuation());
        if allowed {
            assert!(
                matches!(result, Ok((actual, 3)) if actual == value),
                "byte {byte}"
            );
        } else {
            assert!(matches!(result, Err(Error::InvalidConfig)), "byte {byte}");
        }
    }
}

#[test]
fn escapes_refuse_non_ascii_whitespace_and_missing_or_wrong_start() {
    for value in ['é', '中', '\u{a0}', '\u{feff}', '\u{2028}', '\u{1f600}'] {
        assert!(matches!(
            parse(&['\\', value], 0),
            Err(Error::InvalidConfig)
        ));
    }
    assert!(matches!(parse(&['\\'], 0), Err(Error::InvalidConfig)));
    assert!(matches!(parse(&[], 0), Err(Error::InvalidConfig)));
    assert!(matches!(parse(&['x', '#'], 0), Err(Error::InvalidConfig)));
    assert!(matches!(
        parse(&['\\', '#'], usize::MAX),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn escape_parser_does_not_interpret_class_constructs() {
    // The same helper is called both inside and outside classes. These are
    // returned as literals, leaving class structure to the caller.
    for value in ['[', ']', '^', '-', '*', '?', '\\', '#', '!', ' '] {
        let chars = ['[', '\\', value, ']', 'x'];
        assert!(matches!(parse(&chars, 1), Ok((actual, 3)) if actual == value));
    }
}
