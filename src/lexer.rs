use crate::ast::Span;
use crate::diag::Diagnostic;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Int(i64),
    UInt(u64),
    Float(String),
    Str(String),
    FStr(String),

    // Keywords
    Mod,
    Import,
    Pub,
    Struct,
    Enum,
    Fn,
    Dyn,
    Uses,
    Pre,
    Post,
    Let,
    Mut,
    If,
    Else,
    While,
    For,
    In,
    Match,
    Scope,
    Async,
    Spawn,
    Await,
    Return,
    Continue,
    Break,
    True,
    False,
    Some,
    None,
    Ok,
    Err,

    // Symbols
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Dot,
    DotDot,    // ..
    DotDotEq,  // ..=
    DotDotDot, // ...
    Question, // ?
    Arrow,    // ->
    FatArrow, // =>
    Eq,       // =
    EqEq,     // ==
    Bang,     // !
    BangEq,   // !=
    Lt,       // <
    LtEq,     // <=
    Gt,       // >
    GtEq,     // >=
    AndAnd,   // &&
    OrOr,     // ||
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusEq,    // +=
    MinusEq,   // -=
    StarEq,    // *=
    SlashEq,   // /=
    PercentEq, // %=
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    Semi,
    Hash,
    At,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

fn hash_file_id(file: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in file.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

/// A `//` comment, kept out of the token stream so the parser never sees it.
/// `text` includes the `//` and has trailing whitespace removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub line: usize,
    pub text: String,
}

pub fn tokenize(file: &str, src: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    tokenize_with_comments(file, src).map(|(tokens, _)| tokens)
}

/// Like [`tokenize`], but also returns the comments in source order.
pub fn tokenize_with_comments(
    file: &str,
    src: &str,
) -> Result<(Vec<Token>, Vec<Comment>), Vec<Diagnostic>> {
    let file_id = hash_file_id(file);
    let chars: Vec<char> = src.chars().collect();
    let mut tokens = Vec::new();
    let mut comments = Vec::new();
    let mut diags = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let mut col = 1;

    while i < chars.len() {
        let ch = chars[i];

        if ch == ' ' || ch == '\t' || ch == '\r' {
            i += 1;
            col += 1;
            continue;
        }
        if ch == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }

        // Line comments
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            let start = i;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            let text: String = chars[start..i].iter().collect();
            comments.push(Comment {
                line,
                text: text.trim_end().to_string(),
            });
            continue;
        }

        let span = Span { file_id, line, col };

        // String literal
        if ch == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\\' && i + 1 < chars.len() {
                    let next = chars[i + 1];
                    match next {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        'x' => {
                            let esc_line = line;
                            let esc_col = col;
                            if i + 3 >= chars.len() {
                                diags.push(Diagnostic::new(
                                    "E101_LEX_ERROR",
                                    file,
                                    esc_line,
                                    esc_col,
                                    "incomplete hex escape sequence '\\xNN'",
                                ));
                                i += 2;
                                col += 2;
                                continue;
                            }
                            let h1 = chars[i + 2];
                            let h2 = chars[i + 3];
                            match (h1.to_digit(16), h2.to_digit(16)) {
                                (Some(d1), Some(d2)) => {
                                    let byte = ((d1 << 4) | d2) as u8;
                                    if (0x01..=0x7f).contains(&byte) {
                                        s.push(byte as char);
                                    } else {
                                        diags.push(Diagnostic::new(
                                            "E101_LEX_ERROR",
                                            file,
                                            esc_line,
                                            esc_col,
                                            format!(
                                                "hex escape '\\x{}{}' out of allowed ASCII range 0x01..=0x7f",
                                                h1, h2
                                            ),
                                        ));
                                    }
                                    i += 4;
                                    col += 4;
                                }
                                _ => {
                                    diags.push(Diagnostic::new(
                                        "E101_LEX_ERROR",
                                        file,
                                        esc_line,
                                        esc_col,
                                        "invalid or incomplete hex escape sequence '\\xNN'",
                                    ));
                                    if h1 == '"' || h1 == '\n' {
                                        i += 2;
                                        col += 2;
                                    } else if h2 == '"' || h2 == '\n' {
                                        i += 3;
                                        col += 3;
                                    } else {
                                        i += 4;
                                        col += 4;
                                    }
                                }
                            }
                            continue;
                        }
                        other => s.push(other),
                    }
                    i += 2;
                    col += 2;
                    continue;
                }
                if c == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                s.push(c);
                i += 1;
            }
            if !closed {
                diags.push(Diagnostic::new(
                    "E101_LEX_ERROR",
                    file,
                    span.line,
                    span.col,
                    "unterminated string literal",
                ));
            } else {
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    span,
                });
            }
            continue;
        }

        // Integer literal
        if ch.is_ascii_digit() {
            let mut num_str = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                num_str.push(chars[i]);
                i += 1;
                col += 1;
            }
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                num_str.push('.');
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num_str.push(chars[i]);
                    i += 1;
                    col += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Float(num_str),
                    span,
                });
                continue;
            }
            match num_str.parse::<u64>() {
                Ok(n) if n <= i64::MAX as u64 => tokens.push(Token {
                    kind: TokenKind::Int(n as i64),
                    span,
                }),
                Ok(n) => tokens.push(Token {
                    kind: TokenKind::UInt(n),
                    span,
                }),
                Err(_) => diags.push(Diagnostic::new(
                    "E101_LEX_ERROR",
                    file,
                    span.line,
                    span.col,
                    format!("integer literal out of range: {}", num_str),
                )),
            }
            continue;
        }

        // F-string literal: f"..."
        if ch == 'f' && i + 1 < chars.len() && chars[i + 1] == '"' {
            i += 2;
            col += 2;
            let mut raw = String::new();
            let mut depth: usize = 0;
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if depth == 0 {
                    if c == '"' {
                        i += 1;
                        col += 1;
                        closed = true;
                        break;
                    }
                    if c == '{' {
                        if i + 1 < chars.len() && chars[i + 1] == '{' {
                            raw.push_str("{{");
                            i += 2;
                            col += 2;
                            continue;
                        }
                        depth = 1;
                        raw.push('{');
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if c == '}' {
                        if i + 1 < chars.len() && chars[i + 1] == '}' {
                            raw.push_str("}}");
                            i += 2;
                            col += 2;
                            continue;
                        }
                        raw.push('}');
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if c == '\\' && i + 1 < chars.len() {
                        let next = chars[i + 1];
                        match next {
                            'n' => raw.push('\n'),
                            'r' => raw.push('\r'),
                            't' => raw.push('\t'),
                            '"' => raw.push('"'),
                            '\\' => raw.push('\\'),
                            'x' => {
                                let esc_line = line;
                                let esc_col = col;
                                if i + 3 >= chars.len() {
                                    diags.push(Diagnostic::new(
                                        "E101_LEX_ERROR",
                                        file,
                                        esc_line,
                                        esc_col,
                                        "incomplete hex escape sequence '\\xNN'",
                                    ));
                                    i += 2;
                                    col += 2;
                                    continue;
                                }
                                let h1 = chars[i + 2];
                                let h2 = chars[i + 3];
                                match (h1.to_digit(16), h2.to_digit(16)) {
                                    (Some(d1), Some(d2)) => {
                                        let byte = ((d1 << 4) | d2) as u8;
                                        if (0x01..=0x7f).contains(&byte) {
                                            raw.push(byte as char);
                                        } else {
                                            diags.push(Diagnostic::new(
                                                "E101_LEX_ERROR",
                                                file,
                                                esc_line,
                                                esc_col,
                                                format!(
                                                    "hex escape '\\x{}{}' out of allowed ASCII range 0x01..=0x7f",
                                                    h1, h2
                                                ),
                                            ));
                                        }
                                        i += 4;
                                        col += 4;
                                    }
                                    _ => {
                                        diags.push(Diagnostic::new(
                                            "E101_LEX_ERROR",
                                            file,
                                            esc_line,
                                            esc_col,
                                            "invalid or incomplete hex escape sequence '\\xNN'",
                                        ));
                                        if h1 == '"' || h1 == '\n' {
                                            i += 2;
                                            col += 2;
                                        } else if h2 == '"' || h2 == '\n' {
                                            i += 3;
                                            col += 3;
                                        } else {
                                            i += 4;
                                            col += 4;
                                        }
                                    }
                                }
                                continue;
                            }
                            other => raw.push(other),
                        }
                        i += 2;
                        col += 2;
                        continue;
                    }
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    raw.push(c);
                    i += 1;
                } else {
                    if c == '"' {
                        raw.push('"');
                        i += 1;
                        col += 1;
                        while i < chars.len() {
                            let sc = chars[i];
                            if sc == '\\' && i + 1 < chars.len() {
                                raw.push(sc);
                                raw.push(chars[i + 1]);
                                if chars[i + 1] == '\n' {
                                    line += 1;
                                    col = 1;
                                } else {
                                    col += 2;
                                }
                                i += 2;
                                continue;
                            }
                            if sc == '\n' {
                                line += 1;
                                col = 1;
                            } else {
                                col += 1;
                            }
                            raw.push(sc);
                            i += 1;
                            if sc == '"' {
                                break;
                            }
                        }
                        continue;
                    }
                    if c == '{' {
                        depth += 1;
                        raw.push('{');
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if c == '}' {
                        depth -= 1;
                        raw.push('}');
                        i += 1;
                        col += 1;
                        continue;
                    }
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    raw.push(c);
                    i += 1;
                }
            }
            if !closed {
                diags.push(Diagnostic::new(
                    "E101_LEX_ERROR",
                    file,
                    span.line,
                    span.col,
                    "unterminated f-string literal",
                ));
            } else if depth > 0 {
                diags.push(Diagnostic::new(
                    "E101_LEX_ERROR",
                    file,
                    span.line,
                    span.col,
                    "unclosed '{' in f-string literal",
                ));
            } else {
                tokens.push(Token {
                    kind: TokenKind::FStr(raw),
                    span,
                });
            }
            continue;
        }

        // Identifier / keyword
        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut ident = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                ident.push(chars[i]);
                i += 1;
                col += 1;
            }
            let kind = match ident.as_str() {
                "mod" => TokenKind::Mod,
                "import" => TokenKind::Import,
                "pub" => TokenKind::Pub,
                "struct" => TokenKind::Struct,
                "enum" => TokenKind::Enum,
                "fn" => TokenKind::Fn,
                "dyn" => TokenKind::Dyn,
                "uses" => TokenKind::Uses,
                "pre" => TokenKind::Pre,
                "post" => TokenKind::Post,
                "let" => TokenKind::Let,
                "mut" => TokenKind::Mut,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "while" => TokenKind::While,
                "for" => TokenKind::For,
                "in" => TokenKind::In,
                "match" => TokenKind::Match,
                "scope" => TokenKind::Scope,
                "async" => TokenKind::Async,
                "spawn" => TokenKind::Spawn,
                "await" => TokenKind::Await,
                "return" => TokenKind::Return,
                "continue" => TokenKind::Continue,
                "break" => TokenKind::Break,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "Some" => TokenKind::Some,
                "None" => TokenKind::None,
                "Ok" => TokenKind::Ok,
                "Err" => TokenKind::Err,
                _ => TokenKind::Ident(ident),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        // Variadic (...) and range operators (..= and ..)
        if ch == '.' && i + 1 < chars.len() && chars[i + 1] == '.' {
            if i + 2 < chars.len() && chars[i + 2] == '.' {
                tokens.push(Token {
                    kind: TokenKind::DotDotDot,
                    span,
                });
                i += 3;
                col += 3;
                continue;
            }
            if i + 2 < chars.len() && chars[i + 2] == '=' {
                tokens.push(Token {
                    kind: TokenKind::DotDotEq,
                    span,
                });
                i += 3;
                col += 3;
                continue;
            }
            tokens.push(Token {
                kind: TokenKind::DotDot,
                span,
            });
            i += 2;
            col += 2;
            continue;
        }

        // Two-char operators
        if i + 1 < chars.len() {
            let pair = (ch, chars[i + 1]);
            let two = match pair {
                ('-', '>') => Some(TokenKind::Arrow),
                ('+', '=') => Some(TokenKind::PlusEq),
                ('-', '=') => Some(TokenKind::MinusEq),
                ('*', '=') => Some(TokenKind::StarEq),
                ('/', '=') => Some(TokenKind::SlashEq),
                ('%', '=') => Some(TokenKind::PercentEq),
                ('=', '>') => Some(TokenKind::FatArrow),
                ('=', '=') => Some(TokenKind::EqEq),
                ('!', '=') => Some(TokenKind::BangEq),
                ('<', '=') => Some(TokenKind::LtEq),
                ('>', '=') => Some(TokenKind::GtEq),
                ('&', '&') => Some(TokenKind::AndAnd),
                ('|', '|') => Some(TokenKind::OrOr),
                ('<', '<') => Some(TokenKind::Shl),
                ('>', '>') => Some(TokenKind::Shr),
                _ => None,
            };
            if let Some(kind) = two {
                tokens.push(Token { kind, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-char symbols
        let single = match ch {
            '(' => Some(TokenKind::LParen),
            ')' => Some(TokenKind::RParen),
            '{' => Some(TokenKind::LBrace),
            '}' => Some(TokenKind::RBrace),
            '[' => Some(TokenKind::LBracket),
            ']' => Some(TokenKind::RBracket),
            ',' => Some(TokenKind::Comma),
            ':' => Some(TokenKind::Colon),
            '.' => Some(TokenKind::Dot),
            '?' => Some(TokenKind::Question),
            '=' => Some(TokenKind::Eq),
            '!' => Some(TokenKind::Bang),
            '<' => Some(TokenKind::Lt),
            '>' => Some(TokenKind::Gt),
            '+' => Some(TokenKind::Plus),
            '-' => Some(TokenKind::Minus),
            '*' => Some(TokenKind::Star),
            '/' => Some(TokenKind::Slash),
            '%' => Some(TokenKind::Percent),
            '&' => Some(TokenKind::Amp),
            '|' => Some(TokenKind::Pipe),
            '^' => Some(TokenKind::Caret),
            '~' => Some(TokenKind::Tilde),
            ';' => Some(TokenKind::Semi),
            '#' => Some(TokenKind::Hash),
            '@' => Some(TokenKind::At),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(Token { kind, span });
            i += 1;
            col += 1;
            continue;
        }

        diags.push(Diagnostic::new(
            "E101_LEX_ERROR",
            file,
            span.line,
            span.col,
            format!("unexpected character '{}'", ch),
        ));
        i += 1;
        col += 1;
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span { file_id, line, col },
    });

    if diags.is_empty() {
        Ok((tokens, comments))
    } else {
        Err(diags)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lex_str(src: &str) -> Result<String, Vec<Diagnostic>> {
        let tokens = tokenize("test.yt", src)?;
        match &tokens[0].kind {
            TokenKind::Str(s) => Ok(s.clone()),
            other => panic!("expected Str token, got {:?}", other),
        }
    }

    #[test]
    fn hex_escape_valid_ascii() {
        assert_eq!(lex_str(r#""\x01""#).unwrap(), "\u{01}");
        assert_eq!(lex_str(r#""\x1b""#).unwrap(), "\u{1b}");
        assert_eq!(lex_str(r#""\x1B""#).unwrap(), "\u{1b}");
        assert_eq!(lex_str(r#""\x41""#).unwrap(), "A");
        assert_eq!(lex_str(r#""\x7f""#).unwrap(), "\u{7f}");
        assert_eq!(lex_str(r#""\x7F""#).unwrap(), "\u{7f}");
        assert_eq!(
            lex_str(r#""a\x1b[31mhi\x7f""#).unwrap(),
            "a\u{1b}[31mhi\u{7f}"
        );
    }

    #[test]
    fn hex_escape_rejects_nul_and_non_ascii() {
        for bad in [r#""\x00""#, r#""\x80""#, r#""\xff""#, r#""\xFF""#] {
            let err = tokenize("test.yt", bad).unwrap_err();
            assert_eq!(err[0].code, "E101_LEX_ERROR", "input: {bad}");
        }
    }

    #[test]
    fn hex_escape_rejects_truncated_and_non_hex() {
        for bad in [
            r#""\x""#,
            r#""\x4""#,
            r#""\x"#,
            r#""\x4"#,
            r#""\xzz""#,
            r#""\x4g""#,
            r#""\xg4""#,
        ] {
            let err = tokenize("test.yt", bad).unwrap_err();
            assert_eq!(err[0].code, "E101_LEX_ERROR", "input: {bad}");
        }
    }

    #[test]
    fn collects_comments_outside_strings_with_their_lines() {
        let (tokens, comments) = tokenize_with_comments(
            "test.yt",
            "mod t // head\n// own\nlet s = \"http://x\" // tail\n",
        )
        .unwrap();
        assert!(tokens
            .iter()
            .all(|t| !matches!(&t.kind, TokenKind::Ident(s) if s.starts_with("//"))));
        assert_eq!(
            comments,
            vec![
                Comment {
                    line: 1,
                    text: "// head".to_string()
                },
                Comment {
                    line: 2,
                    text: "// own".to_string()
                },
                Comment {
                    line: 3,
                    text: "// tail".to_string()
                },
            ]
        );
    }
}
