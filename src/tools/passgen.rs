use crate::error::AppError;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";

#[derive(Debug, Clone, Copy)]
pub struct CharsetOptions {
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl CharsetOptions {
    /// Parses a short class string like "lud" (lower/upper/digits) into
    /// options; an empty/blank string means "use all four classes".
    pub fn from_classes(classes: &str) -> Self {
        let trimmed = classes.trim();
        if trimmed.is_empty() {
            return Self {
                lower: true,
                upper: true,
                digits: true,
                symbols: true,
            };
        }
        Self {
            lower: trimmed.contains('l'),
            upper: trimmed.contains('u'),
            digits: trimmed.contains('d'),
            symbols: trimmed.contains('s'),
        }
    }
}

pub fn generate(length: usize, options: &CharsetOptions) -> Result<String, AppError> {
    if length == 0 {
        return Err(AppError::Container(
            "length must be greater than zero".into(),
        ));
    }

    let mut charset = Vec::new();
    if options.lower {
        charset.extend_from_slice(LOWER);
    }
    if options.upper {
        charset.extend_from_slice(UPPER);
    }
    if options.digits {
        charset.extend_from_slice(DIGITS);
    }
    if options.symbols {
        charset.extend_from_slice(SYMBOLS);
    }
    if charset.is_empty() {
        return Err(AppError::Container(
            "at least one character class must be enabled".into(),
        ));
    }

    let password: String = (0..length)
        .map(|_| charset[rand::random_range(0..charset.len())] as char)
        .collect();
    Ok(password)
}
