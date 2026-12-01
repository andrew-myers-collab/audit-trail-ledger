// A small JSON reader that keeps object keys in file order, and a string quoter.

pub enum Json {
    Str(String),
    Num(u64),
    Obj(Vec<(String, Json)>),
    Arr(Vec<Json>),
    Other,
}

pub fn parse(text: &str) -> Result<Json, String> {
    let mut p = Parser { b: text.as_bytes(), i: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("unexpected text at byte {}", p.i));
    }
    Ok(v)
}

pub fn get<'a>(obj: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn get_str(obj: &[(String, Json)], key: &str) -> Result<String, String> {
    match get(obj, key) {
        Some(Json::Str(s)) => Ok(s.clone()),
        _ => Err(format!("\"{key}\" must be a string")),
    }
}

pub fn get_num(obj: &[(String, Json)], key: &str) -> Result<u64, String> {
    match get(obj, key) {
        Some(Json::Num(n)) => Ok(*n),
        _ => Err(format!("\"{key}\" must be a whole number")),
    }
}

// Escape quote, backslash, and control characters; keep other text as UTF-8.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn eat(&mut self, c: u8) -> Result<(), String> {
        self.ws();
        if self.peek() != Some(c) {
            return Err(format!("expected '{}' at byte {}", c as char, self.i));
        }
        self.i += 1;
        Ok(())
    }

    // True at the closing bracket. Otherwise expect ',' before every item but the first.
    fn close(&mut self, end: u8, first: bool) -> Result<bool, String> {
        self.ws();
        if self.peek() == Some(end) {
            self.i += 1;
            return Ok(true);
        }
        if !first {
            self.eat(b',')?;
        }
        Ok(false)
    }

    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.peek() {
            Some(b'{') => {
                self.i += 1;
                let mut items = Vec::new();
                while !self.close(b'}', items.is_empty())? {
                    self.ws();
                    let k = self.string()?;
                    self.eat(b':')?;
                    items.push((k, self.value()?));
                }
                Ok(Json::Obj(items))
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                while !self.close(b']', items.is_empty())? {
                    items.push(self.value()?);
                }
                Ok(Json::Arr(items))
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(c) if c.is_ascii_digit() => {
                let start = self.i;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.i += 1;
                }
                let digits = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("");
                digits.parse().map(Json::Num).map_err(|_| format!("number too large at byte {start}"))
            }
            _ => {
                let b = self.b;
                for lit in ["true", "false", "null"] {
                    if b[self.i..].starts_with(lit.as_bytes()) {
                        self.i += lit.len();
                        return Ok(Json::Other);
                    }
                }
                Err(format!("invalid value at byte {}", self.i))
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected a string at byte {}", self.i));
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.peek().ok_or("unterminated string")?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.peek().ok_or("unterminated string")?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' | b'f' | b'n' | b'r' | b't' => {
                            out.push(match e { b'b' => 8, b'f' => 12, b'n' => b'\n', b'r' => b'\r', _ => b'\t' })
                        }
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                if self.b.get(self.i..self.i + 2) != Some(&b"\\u"[..]) {
                                    return Err("unpaired surrogate in \\u escape".into());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("unpaired surrogate in \\u escape".into());
                                }
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            }
                            let ch = char::from_u32(cp).ok_or("invalid \\u escape")?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.i - 1)),
                    }
                }
                c if c < 0x20 => return Err(format!("control character in string at byte {}", self.i - 1)),
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| "invalid UTF-8 in string".to_string())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let b = self.b;
        let h = b.get(self.i..self.i + 4).ok_or("short \\u escape")?;
        if !h.iter().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid \\u escape".into());
        }
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(h).unwrap_or("0"), 16).map_err(|_| "invalid \\u escape".to_string())
    }
}
