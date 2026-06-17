//! Classic ciphers for curiosity/education only -- NONE of these are
//! cryptographically secure. Use the real encrypt/sign screens for
//! anything that actually needs to stay secret or tamper-evident.

pub fn caesar(text: &str, shift: i32, decode: bool) -> String {
    let shift = if decode { -shift } else { shift };
    text.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                (((c as u8 - b'a') as i32 + shift).rem_euclid(26) as u8 + b'a') as char
            } else if c.is_ascii_uppercase() {
                (((c as u8 - b'A') as i32 + shift).rem_euclid(26) as u8 + b'A') as char
            } else {
                c
            }
        })
        .collect()
}

pub fn rot13(text: &str) -> String {
    caesar(text, 13, false)
}

pub fn vigenere(text: &str, key: &str, decode: bool) -> String {
    let key_bytes: Vec<u8> = key
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|b| b.to_ascii_lowercase())
        .collect();
    if key_bytes.is_empty() {
        return text.to_string();
    }

    let mut key_index = 0;
    text.chars()
        .map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            let key_shift = (key_bytes[key_index % key_bytes.len()] - b'a') as i32;
            let shift = if decode { -key_shift } else { key_shift };
            key_index += 1;

            if c.is_ascii_lowercase() {
                (((c as u8 - b'a') as i32 + shift).rem_euclid(26) as u8 + b'a') as char
            } else {
                (((c as u8 - b'A') as i32 + shift).rem_euclid(26) as u8 + b'A') as char
            }
        })
        .collect()
}

pub fn atbash(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                (b'z' - (c as u8 - b'a')) as char
            } else if c.is_ascii_uppercase() {
                (b'Z' - (c as u8 - b'A')) as char
            } else {
                c
            }
        })
        .collect()
}

pub fn xor_encode_to_hex(text: &str, key: &str) -> Result<String, String> {
    if key.is_empty() {
        return Err("key required".into());
    }
    let key_bytes = key.as_bytes();
    let out: Vec<u8> = text
        .bytes()
        .enumerate()
        .map(|(i, b)| b ^ key_bytes[i % key_bytes.len()])
        .collect();
    Ok(hex::encode(out))
}

pub fn xor_decode_from_hex(hex_text: &str, key: &str) -> Result<String, String> {
    if key.is_empty() {
        return Err("key required".into());
    }
    let bytes = hex::decode(hex_text.trim()).map_err(|e| e.to_string())?;
    let key_bytes = key.as_bytes();
    let out: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key_bytes[i % key_bytes.len()])
        .collect();
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub fn rail_fence_encode(text: &str, rails: usize) -> String {
    if rails < 2 {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut fence: Vec<Vec<char>> = vec![Vec::new(); rails];

    let mut row = 0usize;
    let mut dir: isize = 1;
    for &c in &chars {
        fence[row].push(c);
        if row == 0 {
            dir = 1;
        } else if row == rails - 1 {
            dir = -1;
        }
        row = (row as isize + dir) as usize;
    }

    fence.into_iter().flatten().collect()
}

pub fn rail_fence_decode(text: &str, rails: usize) -> String {
    if rails < 2 {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();

    let mut pattern = vec![0usize; len];
    let mut row: isize = 0;
    let mut dir: isize = 1;
    for slot in pattern.iter_mut() {
        *slot = row as usize;
        if row == 0 {
            dir = 1;
        } else if row as usize == rails - 1 {
            dir = -1;
        }
        row += dir;
    }

    // Stable sort preserves left-to-right order within each rail, matching
    // the order rail_fence_encode read characters off in.
    let mut indices: Vec<usize> = (0..len).collect();
    indices.sort_by_key(|&i| pattern[i]);

    let mut result = vec!['\0'; len];
    for (cipher_pos, &orig_pos) in indices.iter().enumerate() {
        result[orig_pos] = chars[cipher_pos];
    }
    result.into_iter().collect()
}
