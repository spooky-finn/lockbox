use crate::records::generator::*;

#[test]
fn passphrase_uses_the_selected_number_of_hyphenated_words() {
    let words = bip39::Language::English.word_list();
    for word_count in [6, 12] {
        let settings = Settings {
            mode: Mode::Passphrase,
            word_count,
            ..Settings::default()
        };
        let passphrase = settings.generate().unwrap();
        let generated: Vec<_> = passphrase.split('-').collect();
        assert_eq!(generated.len(), word_count);
        assert!(generated.iter().all(|word| words.contains(word)));
    }
}

#[test]
fn passphrase_validates_word_count_and_reports_word_entropy() {
    let mut settings = Settings {
        mode: Mode::Passphrase,
        ..Settings::default()
    };
    assert_eq!(settings.entropy_bits(), 66.0);
    for invalid_count in [5, 13] {
        settings.word_count = invalid_count;
        assert_eq!(
            settings.generate().unwrap_err(),
            GeneratorError::InvalidWordCount
        );
    }
}

#[test]
fn default_password_has_the_length_and_only_allowed_characters() {
    let password = Settings::default().generate().unwrap();
    assert_eq!(password.chars().count(), 24);
    let allowed = format!("{LOWER}{UPPER}{DIGITS}{SYMBOLS}");
    assert!(password.chars().all(|c| allowed.contains(c)));
}

#[test]
fn every_chosen_set_is_present() {
    let options = Options {
        length: 8,
        ..Options::default()
    };
    for _ in 0..500 {
        let password = generate(&options).unwrap();
        for set in [LOWER, UPPER, DIGITS, SYMBOLS] {
            assert!(password.chars().any(|c| set.contains(c)), "{set}");
        }
    }
}

#[test]
fn ambiguous_characters_can_be_avoided() {
    let options = Options {
        length: 128,
        avoid_ambiguous: true,
        ..Options::default()
    };
    for _ in 0..100 {
        let password = generate(&options).unwrap();
        assert!(!password.chars().any(|c| AMBIGUOUS.contains(c)));
    }
}

#[test]
fn single_set_gives_only_its_characters() {
    let options = Options {
        lower: false,
        upper: false,
        symbols: false,
        ..Options::default()
    };
    assert!(
        generate(&options)
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_digit())
    );
}

#[test]
fn invalid_options_are_rejected() {
    let none = Options {
        lower: false,
        upper: false,
        digits: false,
        symbols: false,
        ..Options::default()
    };
    assert_eq!(generate(&none).unwrap_err(), GeneratorError::NoCharacters);
    for length in [7, 129] {
        let options = Options {
            length,
            ..Options::default()
        };
        assert_eq!(
            generate(&options).unwrap_err(),
            GeneratorError::InvalidLength
        );
    }
}

#[test]
fn entropy_follows_length_and_alphabet() {
    let options = Options::default();
    assert_eq!(options.alphabet_size(), 26 + 26 + 10 + 28);
    assert!((options.entropy_bits() - 24.0 * 90f64.log2()).abs() < 1e-9);
    let fewer = Options {
        avoid_ambiguous: true,
        ..options
    };
    assert_eq!(fewer.alphabet_size(), 90 - AMBIGUOUS.len());
}

/// Loose check against bias: 100 000 digits, each within ±7 % of the expected count.
#[test]
fn characters_are_spread_evenly() {
    let options = Options {
        length: 100,
        lower: false,
        upper: false,
        symbols: false,
        ..Options::default()
    };
    let mut counts = [0usize; 10];
    for _ in 0..1000 {
        for c in generate(&options).unwrap().chars() {
            counts[c.to_digit(10).unwrap() as usize] += 1;
        }
    }
    for count in counts {
        assert!((9_300..=10_700).contains(&count), "{counts:?}");
    }
}
