use crate::ast::*;
use crate::diag::Diagnostic;
use crate::lexer::{Token, TokenKind};

pub fn parse_module(file: &str, tokens: &[Token]) -> Result<Module, Vec<Diagnostic>> {
    let mut module = parse_surface(file, tokens)?;
    // Constants imported from other modules are resolved later, by the loader.
    let imports = Default::default();
    let complete = module.imports.is_empty();
    let diags = crate::lower::lower_module(file, &mut module, &imports, complete);
    if diags.is_empty() {
        Ok(module)
    } else {
        Err(diags)
    }
}

/// Parses without lowering, so the module still mirrors the source text.
/// Only tools that print source back, such as the formatter, want this.
pub fn parse_surface(file: &str, tokens: &[Token]) -> Result<Module, Vec<Diagnostic>> {
    let mut p = Parser {
        file: file.to_string(),
        tokens,
        pos: 0,
        diags: Vec::new(),
        no_struct_lit: false,
    };
    let module = p.parse_mod();
    if p.diags.is_empty() {
        Ok(module)
    } else {
        Err(p.diags)
    }
}

struct Parser<'a> {
    file: String,
    tokens: &'a [Token],
    pos: usize,
    diags: Vec<Diagnostic>,
    no_struct_lit: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_next(&self) -> &Token {
        self.tokens
            .get(self.pos + 1)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn advance(&mut self) -> &Token {
        let idx = self.pos.min(self.tokens.len().saturating_sub(1));
        if !matches!(self.tokens[idx].kind, TokenKind::Eof) {
            self.pos += 1;
        }
        &self.tokens[idx]
    }

    fn err(&mut self, span: Span, msg: impl Into<String>) {
        self.diags
            .push(Diagnostic::new("E102_PARSE_ERROR", &self.file, span.line, span.col, msg));
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> bool {
        if self.peek().kind == expected {
            self.advance();
            true
        } else {
            let sp = self.peek().span;
            self.err(sp, format!("expected {}", label));
            false
        }
    }

    fn expect_ident(&mut self, label: &str) -> Option<(String, Span)> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                Some((s, tok.span))
            }
            // Allow Ok/Err/Some/None as enum variant names or field names where expected
            TokenKind::Ok => {
                self.advance();
                Some(("Ok".to_string(), tok.span))
            }
            TokenKind::Err => {
                self.advance();
                Some(("Err".to_string(), tok.span))
            }
            TokenKind::Some => {
                self.advance();
                Some(("Some".to_string(), tok.span))
            }
            TokenKind::None => {
                self.advance();
                Some(("None".to_string(), tok.span))
            }
            _ => {
                self.err(tok.span, format!("expected {}", label));
                None
            }
        }
    }

    fn parse_mod(&mut self) -> Module {
        let name = if self.peek().kind == TokenKind::Mod {
            self.advance();
            self.expect_ident("module name")
                .map(|(s, _)| s)
                .unwrap_or_else(|| "unknown".to_string())
        } else {
            let sp = self.peek().span;
            self.err(sp, "module must start with 'mod <name>'");
            "unknown".to_string()
        };

        let mut imports = Vec::new();
        while self.peek().kind == TokenKind::Import {
            let sp = self.peek().span;
            self.advance();
            if let Some((iname, _)) = self.expect_ident("module name after 'import'") {
                imports.push(ImportDecl { name: iname, span: sp });
            }
        }

        let mut opaque_types = Vec::new();
        let mut links: Vec<LinkSpec> = Vec::new();
        let mut structs = Vec::new();
        let mut enums = Vec::new();
        let mut traits = Vec::new();
        let mut impls = Vec::new();
        let mut functions = Vec::new();
        let mut consts = Vec::new();

        while !matches!(self.peek().kind, TokenKind::Eof) {
            let span = self.peek().span;
            let attrs = self.parse_item_attrs();
            let is_no_heap = attrs.is_no_heap;
            let is_pub = if self.peek().kind == TokenKind::Pub {
                self.advance();
                true
            } else {
                false
            };

            match self.peek().kind {
                // `const` is a keyword only here, so it stays usable as a name elsewhere.
                TokenKind::Ident(ref s) if s == "const" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(c) = self.parse_const(is_pub, span) {
                        consts.push(c);
                    }
                }
                TokenKind::Ident(ref s) if s == "opaque" => {
                    self.advance();
                    if let TokenKind::Ident(ref kw) = self.peek().kind {
                        if kw == "type" {
                            self.advance();
                        } else {
                            self.err(self.peek().span, "expected 'type' after 'opaque'");
                        }
                    } else {
                        self.err(self.peek().span, "expected 'type' after 'opaque'");
                    }
                    if let Some((oname, ospan)) = self.expect_ident("opaque type name") {
                        if self.peek().kind == TokenKind::Semi {
                            self.advance();
                        }
                        opaque_types.push(OpaqueTypeDecl {
                            is_pub,
                            name: oname,
                            span: ospan,
                        });
                    }
                }
                TokenKind::Ident(ref s) if s == "linear" => {
                    self.advance();
                    if let Some(st) = self.parse_struct(is_pub, true, attrs.is_repr_c, attrs.derives, span) {
                        structs.push(st);
                    }
                }
                TokenKind::Struct => {
                    if let Some(s) = self.parse_struct(is_pub, false, attrs.is_repr_c, attrs.derives, span) {
                        structs.push(s);
                    }
                }
                TokenKind::Enum => {
                    if let Some(e) = self.parse_enum(is_pub, attrs.is_repr_c, attrs.derives, span) {
                        enums.push(e);
                    }
                }
                TokenKind::Ident(ref s) if s == "extern" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(ref lk) = attrs.link {
                        if !links.iter().any(|x| x.lib == lk.lib && x.header == lk.header && x.framework == lk.framework) {
                            links.push(lk.clone());
                        }
                    }
                    let mut is_c_abi = false;
                    if let TokenKind::Str(ref abi) = self.peek().kind {
                        let abi_s = abi.clone();
                        let abi_sp = self.peek().span;
                        self.advance();
                        if abi_s == "C" || abi_s == "c" {
                            is_c_abi = true;
                        } else {
                            self.err(abi_sp, format!("unsupported extern ABI '{}'; expected \"C\"", abi_s));
                            is_c_abi = true;
                        }
                    }
                    if is_c_abi && (self.peek().kind == TokenKind::LBrace || self.peek().kind == TokenKind::Uses) {
                        let mut block_uses = Vec::new();
                        if self.peek().kind == TokenKind::Uses {
                            self.advance();
                            self.expect(TokenKind::LBracket, "'['");
                            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                                if let Some(cap) = self.parse_capability() {
                                    block_uses.push(cap);
                                } else {
                                    break;
                                }
                                if self.peek().kind == TokenKind::Comma {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                            self.expect(TokenKind::RBracket, "']'");
                        }
                        self.expect(TokenKind::LBrace, "'{'");
                        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                            let fspan = self.peek().span;
                            let fattrs = self.parse_item_attrs();
                            let f_pub = if self.peek().kind == TokenKind::Pub {
                                self.advance();
                                true
                            } else {
                                is_pub
                            };
                            let merged_link = fattrs.link.clone().or_else(|| attrs.link.clone());
                            if let Some(ref lk) = merged_link {
                                if !links.iter().any(|x| x.lib == lk.lib && x.header == lk.header && x.framework == lk.framework) {
                                    links.push(lk.clone());
                                }
                            }
                            if let Some(mut f) = self.parse_fn_ext(
                                f_pub,
                                true,
                                true,
                                fattrs.is_no_heap || is_no_heap,
                                false,
                                false,
                                merged_link,
                                fattrs.link_name,
                                fattrs.export_name,
                                fspan,
                            ) {
                                for u in &block_uses {
                                    if !f.uses.contains(u) {
                                        f.uses.push(u.clone());
                                    }
                                }
                                functions.push(f);
                            } else {
                                self.advance();
                            }
                        }
                        self.expect(TokenKind::RBrace, "'}'");
                    } else {
                        if let Some(f) = self.parse_fn_ext(
                            is_pub,
                            true,
                            is_c_abi,
                            is_no_heap,
                            false,
                            is_c_abi,
                            attrs.link,
                            attrs.link_name,
                            attrs.export_name,
                            span,
                        ) {
                            functions.push(f);
                        }
                    }
                }
                TokenKind::Ident(ref s) if s == "trait" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(t) = self.parse_trait(is_pub, span) {
                        traits.push(t);
                    }
                }
                TokenKind::Ident(ref s) if s == "impl" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(im) = self.parse_impl(span) {
                        impls.push(im);
                    }
                }
                TokenKind::Async => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(f) = self.parse_fn(is_pub, false, is_no_heap, true, false, span) {
                        functions.push(f);
                    }
                }
                TokenKind::Fn => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    if let Some(f) = self.parse_fn(is_pub, false, is_no_heap, false, false, span) {
                        functions.push(f);
                    }
                }
                _ => {
                    self.err(self.peek().span, "expected 'struct', 'enum', or 'fn'");
                    self.advance();
                    while !matches!(
                        self.peek().kind,
                        TokenKind::Pub
                            | TokenKind::Struct
                            | TokenKind::Enum
                            | TokenKind::Async
                            | TokenKind::Fn
                            | TokenKind::Eof
                    ) {
                        self.advance();
                    }
                }
            }
        }

        Module {
            name,
            consts,
            const_exports: Default::default(),
            const_pins: Default::default(),
            imports,
            opaque_types,
            links,
            structs,
            enums,
            traits,
            impls,
            functions,
        }
    }

    fn parse_const(&mut self, is_pub: bool, span: Span) -> Option<ConstDecl> {
        let (name, _) = self.expect_ident("constant name")?;
        if !self.expect(TokenKind::Colon, "':' and a type after the constant name") {
            return None;
        }
        let ty = self.parse_type()?;
        if !self.expect(TokenKind::Eq, "'='") {
            return None;
        }
        let value = self.parse_expr()?;
        if self.peek().kind == TokenKind::Semi {
            self.advance();
        }
        Some(ConstDecl {
            is_pub,
            name,
            ty,
            value,
            span,
        })
    }

    fn parse_derive_args(&mut self, derives: &mut Vec<String>) {
        self.expect(TokenKind::LParen, "'('");
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if let Some((dname, _)) = self.expect_ident("derive name") {
                derives.push(dname);
            } else {
                break;
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
    }

    fn parse_link_args(&mut self, span: Span) -> LinkSpec {
        let mut spec = LinkSpec { span, ..Default::default() };
        self.expect(TokenKind::LParen, "'('");
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if let TokenKind::Str(s) = self.peek().kind.clone() {
                self.advance();
                spec.lib = Some(s);
            } else if let Some((key, _)) = self.expect_ident("link attribute key") {
                self.expect(TokenKind::Eq, "'='");
                if let TokenKind::Str(val) = self.peek().kind.clone() {
                    self.advance();
                    match key.as_str() {
                        "lib" | "name" => spec.lib = Some(val),
                        "header" => spec.header = Some(val),
                        "framework" => spec.framework = Some(val),
                        other => self.err(span, format!("unknown #[link(...)] key '{}'", other)),
                    }
                } else {
                    self.err(self.peek().span, "expected string literal value in #[link(...)]");
                    break;
                }
            } else {
                break;
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
        spec
    }

    fn parse_attr_body(&mut self, attr: &str, span: Span, attrs: &mut ItemAttrs) {
        if crate::no_heap::is_no_heap_attr(attr) {
            attrs.is_no_heap = true;
        } else if attr == "derive" && self.peek().kind == TokenKind::LParen {
            self.parse_derive_args(&mut attrs.derives);
        } else if attr == "repr" && self.peek().kind == TokenKind::LParen {
            self.advance();
            if let Some((rname, rspan)) = self.expect_ident("repr name") {
                if rname == "C" {
                    attrs.is_repr_c = true;
                } else {
                    self.err(rspan, format!("unsupported #[repr({})]; expected #[repr(C)]", rname));
                }
            }
            self.expect(TokenKind::RParen, "')'");
        } else if attr == "link" && self.peek().kind == TokenKind::LParen {
            attrs.link = Some(self.parse_link_args(span));
        } else if attr == "link_name" && self.peek().kind == TokenKind::Eq {
            self.advance();
            if let TokenKind::Str(val) = self.peek().kind.clone() {
                self.advance();
                attrs.link_name = Some(val);
            } else {
                self.err(self.peek().span, "expected string literal after link_name =");
            }
        } else if attr == "export_name" && self.peek().kind == TokenKind::Eq {
            self.advance();
            if let TokenKind::Str(val) = self.peek().kind.clone() {
                self.advance();
                attrs.export_name = Some(val);
            } else {
                self.err(self.peek().span, "expected string literal after export_name =");
            }
        }
    }

    fn parse_item_attrs(&mut self) -> ItemAttrs {
        let mut attrs = ItemAttrs::default();
        loop {
            let span = self.peek().span;
            match self.peek().kind {
                TokenKind::Hash if self.peek_next().kind == TokenKind::LBracket => {
                    self.advance();
                    self.advance();
                    if let Some((attr, _)) = self.expect_ident("attribute name") {
                        self.parse_attr_body(&attr, span, &mut attrs);
                    }
                    self.expect(TokenKind::RBracket, "']'");
                }
                TokenKind::At => {
                    self.advance();
                    if let Some((attr, _)) = self.expect_ident("attribute name") {
                        self.parse_attr_body(&attr, span, &mut attrs);
                    }
                }
                _ => break,
            }
        }
        attrs
    }

    fn parse_trait(&mut self, is_pub: bool, span: Span) -> Option<TraitDecl> {
        let (name, _) = self.expect_ident("trait name")?;
        self.expect(TokenKind::LBrace, "'{'");
        let mut methods = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let mspan = self.peek().span;
            let attrs = self.parse_item_attrs();
            if !attrs.derives.is_empty() {
                self.err(mspan, "#[derive(...)] is only supported on struct and enum declarations");
            }
            if let Some(m) = self.parse_fn(true, false, attrs.is_no_heap, false, true, mspan) {
                methods.push(m);
            } else {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(TraitDecl { is_pub, name, methods, span })
    }

    fn parse_impl(&mut self, span: Span) -> Option<ImplDecl> {
        let (trait_name, _) = self.expect_ident("trait name")?;
        self.expect(TokenKind::For, "'for'");
        let target_ty = self.parse_type()?;
        self.expect(TokenKind::LBrace, "'{'");
        let mut methods = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let mspan = self.peek().span;
            let attrs = self.parse_item_attrs();
            if !attrs.derives.is_empty() {
                self.err(mspan, "#[derive(...)] is only supported on struct and enum declarations");
            }
            if let Some(m) = self.parse_fn(true, false, attrs.is_no_heap, false, false, mspan) {
                methods.push(m);
            } else {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(ImplDecl { trait_name, target_ty, methods, span })
    }

    fn parse_type_params(&mut self) -> (Vec<String>, Vec<(String, Vec<String>)>) {
        let mut type_params = Vec::new();
        let mut type_param_bounds: Vec<(String, Vec<String>)> = Vec::new();
        if self.peek().kind == TokenKind::LBracket {
            self.advance();
            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                let Some((tp, _)) = self.expect_ident("type parameter") else {
                    break;
                };
                let mut bounds = Vec::new();
                if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    loop {
                        let Some((tr_name, _)) = self.expect_ident("trait bound name") else {
                            break;
                        };
                        bounds.push(tr_name);
                        if self.peek().kind == TokenKind::Plus {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !bounds.is_empty() {
                    type_param_bounds.push((tp.clone(), bounds));
                }
                type_params.push(tp);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RBracket, "']'");
        }
        (type_params, type_param_bounds)
    }

    fn try_parse_type_args_before(&mut self, follow: &TokenKind) -> Vec<Type> {
        if self.peek().kind != TokenKind::LBracket {
            return Vec::new();
        }
        let saved_pos = self.pos;
        let saved_diags = self.diags.len();
        self.advance(); // '['
        let mut args = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
            if let Some(ty) = self.parse_type() {
                args.push(ty);
            } else {
                self.pos = saved_pos;
                self.diags.truncate(saved_diags);
                return Vec::new();
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        if self.peek().kind != TokenKind::RBracket || args.is_empty() {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Vec::new();
        }
        self.advance(); // ']'
        if &self.peek().kind == follow {
            args
        } else {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            Vec::new()
        }
    }

    fn parse_struct(
        &mut self,
        is_pub: bool,
        is_linear: bool,
        is_repr_c: bool,
        derives: Vec<String>,
        span: Span,
    ) -> Option<StructDecl> {
        self.expect(TokenKind::Struct, "'struct'");
        let (name, _) = self.expect_ident("struct name")?;
        let (type_params, type_param_bounds) = self.parse_type_params();
        self.expect(TokenKind::LBrace, "'{'");
        let mut fields = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let (fname, fspan) = self.expect_ident("field name")?;
            self.expect(TokenKind::Colon, "':'");
            let ty = self.parse_type().unwrap_or(Type::I64);
            fields.push(FieldDecl {
                name: fname,
                ty,
                span: fspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else if !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                let sp = self.peek().span;
                self.err(sp, "expected ',' after struct field (or '}' to close struct)");
                if !matches!(self.peek().kind, TokenKind::Ident(_)) {
                    break;
                }
            } else {
                break;
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(StructDecl {
            is_pub,
            is_linear,
            is_repr_c,
            name,
            type_params,
            type_param_bounds,
            derives,
            fields,
            span,
        })
    }

    fn parse_enum(&mut self, is_pub: bool, is_repr_c: bool, derives: Vec<String>, span: Span) -> Option<EnumDecl> {
        self.expect(TokenKind::Enum, "'enum'");
        let (name, _) = self.expect_ident("enum name")?;
        let (type_params, type_param_bounds) = self.parse_type_params();
        self.expect(TokenKind::LBrace, "'{'");
        let mut variants = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let (vname, vspan) = self.expect_ident("variant name")?;
            let payload = if self.peek().kind == TokenKind::LParen {
                self.advance();
                let ty = self.parse_type();
                self.expect(TokenKind::RParen, "')'");
                ty
            } else {
                None
            };
            variants.push(VariantDecl {
                name: vname,
                payload,
                span: vspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(EnumDecl {
            is_pub,
            is_repr_c,
            name,
            type_params,
            type_param_bounds,
            derives,
            variants,
            span,
        })
    }

    fn parse_type(&mut self) -> Option<Type> {
        let tok = self.peek().clone();
        if tok.kind == TokenKind::Dyn {
            self.advance();
            let (trait_name, _) = self.expect_ident("trait name after 'dyn'")?;
            return Some(Type::DynTrait(trait_name));
        }
        if tok.kind == TokenKind::Fn {
            self.advance();
            self.expect(TokenKind::LParen, "'(' after 'fn'");
            let mut params = Vec::new();
            while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                if matches!(self.peek().kind, TokenKind::Ident(_))
                    && self.tokens.get(self.pos + 1).is_some_and(|t| t.kind == TokenKind::Colon)
                {
                    self.advance();
                    self.advance();
                }
                if let Some(pt) = self.parse_type() {
                    params.push(pt);
                }
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RParen, "')'");
            self.expect(TokenKind::Arrow, "'->'");
            let ret = self.parse_type()?;
            let mut uses = Vec::new();
            if self.peek().kind == TokenKind::Uses {
                self.advance();
                self.expect(TokenKind::LBracket, "'[' after 'uses'");
                while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                    if let Some(cap) = self.parse_capability() {
                        uses.push(cap);
                    }
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBracket, "']'");
                uses.sort();
                uses.dedup();
            }
            return Some(Type::Fn(params, Box::new(ret), uses));
        }
        if let TokenKind::Ident(s) = tok.kind {
            self.advance();
            match s.as_str() {
                "i64" => Some(Type::I64),
                "u8" | "byte" => Some(Type::U8),
                "u32" => Some(Type::U32),
                "u64" => Some(Type::U64),
                "f32" => Some(Type::F32),
                "f64" => Some(Type::F64),
                "bool" => Some(Type::Bool),
                "str" => Some(Type::Str),
                "unit" => Some(Type::Unit),
                "ptr" => Some(Type::Ptr),
                "Ptr" => {
                    self.expect(TokenKind::LBracket, "'[' after 'Ptr'");
                    let inner = self.parse_type().unwrap_or(Type::CVoid);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::PtrT(Box::new(inner)))
                }
                "MutPtr" => {
                    self.expect(TokenKind::LBracket, "'[' after 'MutPtr'");
                    let inner = self.parse_type().unwrap_or(Type::CVoid);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::MutPtrT(Box::new(inner)))
                }
                "c_str" => Some(Type::CStr),
                "c_int" => Some(Type::CInt),
                "c_uint" => Some(Type::CUInt),
                "c_long" => Some(Type::CLong),
                "c_ulong" => Some(Type::CULong),
                "c_short" => Some(Type::CShort),
                "c_ushort" => Some(Type::CUShort),
                "c_char" => Some(Type::CChar),
                "c_uchar" => Some(Type::CUChar),
                "c_size" => Some(Type::CSize),
                "c_ssize" => Some(Type::CSSize),
                "c_float" => Some(Type::CFloat),
                "c_double" => Some(Type::CDouble),
                "c_void" => Some(Type::CVoid),
                "tensor" => {
                    self.expect(TokenKind::LBracket, "'[' after 'tensor'");
                    let elem = self.parse_type().unwrap_or(Type::F32);
                    let mut dims = Vec::new();
                    while self.peek().kind == TokenKind::Comma {
                        self.advance();
                        let dtok = self.peek().clone();
                        match dtok.kind {
                            TokenKind::Int(v @ 1..=1_048_576) => {
                                dims.push(v as usize);
                                self.advance();
                            }
                            TokenKind::Int(_) | TokenKind::UInt(_) => {
                                self.err(dtok.span, "tensor dimension must be between 1 and 1048576");
                                dims.push(1);
                                self.advance();
                            }
                            _ => {
                                self.err(dtok.span, "tensor[f32, 2, 3] requires positive integer literal dimensions");
                                dims.push(1);
                            }
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    if dims.is_empty() {
                        self.err(tok.span, "tensor[T, ...] requires at least one static dimension");
                    }
                    Some(Type::Tensor(Box::new(elem), dims))
                }
                "bytes" if self.peek().kind == TokenKind::LBracket => {
                    self.expect(TokenKind::LBracket, "'[' after 'bytes'");
                    let ltok = self.peek().clone();
                    let n = match ltok.kind {
                        TokenKind::Int(v @ 1..=1_048_576) => v as usize,
                        TokenKind::Int(v) if v > 0 => {
                            self.err(ltok.span, "bytes[N] length exceeds 1048576 bytes");
                            1
                        }
                        TokenKind::UInt(_) => {
                            self.err(ltok.span, "bytes[N] length exceeds 1048576 bytes");
                            1
                        }
                        _ => {
                            self.err(ltok.span, "bytes[N] requires a positive integer literal length");
                            1
                        }
                    };
                    if matches!(ltok.kind, TokenKind::Int(_) | TokenKind::UInt(_)) {
                        self.advance();
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Bytes(n))
                }
                "secret" => {
                    self.expect(TokenKind::LBracket, "'[' after 'secret'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Secret(Box::new(inner)))
                }
                "untrusted" => {
                    self.expect(TokenKind::LBracket, "'[' after 'untrusted'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Untrusted(Box::new(inner)))
                }
                "canary" => {
                    self.expect(TokenKind::LBracket, "'[' after 'canary'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Canary(Box::new(inner)))
                }
                "uncertain" => {
                    self.expect(TokenKind::LBracket, "'[' after 'uncertain'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Uncertain(Box::new(inner)))
                }
                "opt" => {
                    self.expect(TokenKind::LBracket, "'[' after 'opt'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Opt(Box::new(inner)))
                }
                "res" => {
                    self.expect(TokenKind::LBracket, "'[' after 'res'");
                    let ok_ty = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::Comma, "',' in res[T, E]");
                    let err_ty = self.parse_type().unwrap_or(Type::Str);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Res(Box::new(ok_ty), Box::new(err_ty)))
                }
                "vec" => {
                    self.expect(TokenKind::LBracket, "'[' after 'vec'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Vec(Box::new(inner)))
                }
                "chan" => {
                    self.expect(TokenKind::LBracket, "'[' after 'chan'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Chan(Box::new(inner)))
                }
                "Task" | "task" => {
                    self.expect(TokenKind::LBracket, "'[' after 'Task'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Task(Box::new(inner)))
                }
                "map" => {
                    self.expect(TokenKind::LBracket, "'[' after 'map'");
                    let kt = self.parse_type().unwrap_or(Type::Str);
                    self.expect(TokenKind::Comma, "',' in map[K, V]");
                    let vt = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Map(Box::new(kt), Box::new(vt)))
                }
                _ => {
                    if self.peek().kind == TokenKind::LBracket {
                        self.advance();
                        let mut args = Vec::new();
                        while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                            if let Some(arg) = self.parse_type() {
                                args.push(arg);
                            } else {
                                break;
                            }
                            if self.peek().kind == TokenKind::Comma {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                        self.expect(TokenKind::RBracket, "']'");
                        if args.is_empty() {
                            Some(Type::Named(s))
                        } else {
                            Some(Type::GenericInst(s, args))
                        }
                    } else {
                        Some(Type::Named(s))
                    }
                }
            }
        } else {
            self.err(
                tok.span,
                "expected type name (i64, bool, str, unit, opt[T], res[T, E], vec[T], or user type)",
            );
            None
        }
    }

    fn parse_capability(&mut self) -> Option<String> {
        let (first, _) = self.expect_ident("capability name")?;
        let mut cap = first;
        if self.peek().kind == TokenKind::Dot {
            self.advance();
            let (second, _) = self.expect_ident("sub-capability name")?;
            cap.push('.');
            cap.push_str(&second);
        }
        if self.peek().kind == TokenKind::LParen {
            self.advance();
            if let TokenKind::Str(scope) = self.peek().kind.clone() {
                self.advance();
                self.expect(TokenKind::RParen, "')'");
                cap.push_str("(\"");
                cap.push_str(&scope);
                cap.push_str("\")");
            } else {
                let sp = self.peek().span;
                self.err(sp, "expected string literal scope in capability");
                return None;
            }
        }
        Some(cap)
    }

    fn parse_fn(&mut self, is_pub: bool, is_extern: bool, is_no_heap: bool, is_async: bool, allow_default_body: bool, span: Span) -> Option<FnDecl> {
        self.parse_fn_ext(is_pub, is_extern, false, is_no_heap, is_async, allow_default_body, None, None, None, span)
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_fn_ext(
        &mut self,
        is_pub: bool,
        is_extern: bool,
        is_c_abi: bool,
        is_no_heap: bool,
        is_async: bool,
        allow_default_body: bool,
        link: Option<LinkSpec>,
        link_name: Option<String>,
        export_name: Option<String>,
        span: Span,
    ) -> Option<FnDecl> {
        if !self.expect(TokenKind::Fn, "'fn'") {
            return None;
        }
        let (name, name_span) = self.expect_ident("function name")?;
        if is_extern && crate::loader::extern_link_name(&name) != name {
            self.err(
                name_span,
                format!("extern function name '{name}' contains a sequence reserved for module mangling"),
            );
        }
        let mut type_params = Vec::new();
        let mut type_param_bounds: Vec<(String, Vec<String>)> = Vec::new();
        if self.peek().kind == TokenKind::LBracket {
            self.advance();
            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                let (tp, _) = self.expect_ident("type parameter")?;
                let mut bounds = Vec::new();
                if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    loop {
                        let (tr_name, _) = self.expect_ident("trait bound name")?;
                        bounds.push(tr_name);
                        if self.peek().kind == TokenKind::Plus {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !bounds.is_empty() {
                    type_param_bounds.push((tp.clone(), bounds));
                }
                type_params.push(tp);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RBracket, "']'");
        }
        self.expect(TokenKind::LParen, "'('");

        let mut params = Vec::new();
        let mut is_variadic = false;
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if self.peek().kind == TokenKind::DotDotDot {
                let vspan = self.peek().span;
                self.advance();
                if !is_extern {
                    self.err(vspan, "variadic '...' parameters are only allowed in extern \"C\" function declarations");
                }
                is_variadic = true;
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                }
                break;
            }
            let (pname, pspan) = self.expect_ident("parameter name")?;
            self.expect(TokenKind::Colon, "':'");
            let ty = self.parse_type().unwrap_or(Type::I64);
            params.push(Param {
                name: pname,
                ty,
                span: pspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");

        let ret_ty = if self.peek().kind == TokenKind::Arrow {
            self.advance();
            self.parse_type().unwrap_or(Type::Unit)
        } else {
            Type::Unit
        };

        let mut uses = Vec::new();
        let mut pre = Vec::new();
        let mut post = Vec::new();

        loop {
            match self.peek().kind {
                TokenKind::Uses => {
                    self.advance();
                    self.expect(TokenKind::LBracket, "'['");
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        if let Some(c) = self.parse_capability() {
                            uses.push(c);
                        }
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                }
                TokenKind::Pre => {
                    let sp = self.peek().span;
                    self.advance();
                    let prev = self.no_struct_lit;
                    self.no_struct_lit = true;
                    let expr_opt = self.parse_expr();
                    self.no_struct_lit = prev;
                    if let Some(expr) = expr_opt {
                        let raw = expr_to_string(&expr);
                        pre.push(PreContract {
                            expr,
                            raw,
                            span: sp,
                        });
                    }
                }
                TokenKind::Post => {
                    let sp = self.peek().span;
                    self.advance();
                    self.expect(TokenKind::LParen, "'('");
                    let (rname, _) = self
                        .expect_ident("post result binding")
                        .unwrap_or_else(|| ("out".to_string(), sp));
                    self.expect(TokenKind::RParen, "')'");
                    self.expect(TokenKind::FatArrow, "'=>'");
                    let prev = self.no_struct_lit;
                    self.no_struct_lit = true;
                    let expr_opt = self.parse_expr();
                    self.no_struct_lit = prev;
                    if let Some(expr) = expr_opt {
                        let raw = expr_to_string(&expr);
                        post.push(PostContract {
                            result_name: rname,
                            expr,
                            raw,
                            span: sp,
                        });
                    }
                }
                _ => break,
            }
        }

        let (is_extern, body) = if is_extern && allow_default_body && self.peek().kind == TokenKind::LBrace {
            (false, self.parse_block()?)
        } else if is_extern {
            if self.peek().kind == TokenKind::Semi {
                self.advance();
            }
            (true, Vec::new())
        } else if allow_default_body {
            if self.peek().kind == TokenKind::LBrace {
                (false, self.parse_block()?)
            } else {
                if self.peek().kind == TokenKind::Semi {
                    self.advance();
                }
                (true, Vec::new())
            }
        } else {
            (false, self.parse_block()?)
        };

        Some(FnDecl {
            is_pub,
            is_extern,
            is_c_abi,
            is_variadic,
            is_no_heap,
            is_async,
            link,
            link_name,
            export_name,
            name,
            type_params,
            type_param_bounds,
            required_trait_impls: Vec::new(),
            params,
            ret_ty,
            uses,
            pre,
            post,
            body,
            span,
        })
    }

    fn parse_block(&mut self) -> Option<Vec<Stmt>> {
        if !self.expect(TokenKind::LBrace, "'{'") {
            return None;
        }
        let mut stmts = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            if let Some(stmt) = self.parse_stmt() {
                stmts.push(stmt);
            } else {
                self.advance();
            }
            if self.peek().kind == TokenKind::Semi {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(stmts)
    }

    fn parse_pattern(&mut self) -> Option<Pattern> {
        let first = self.parse_pattern_atom()?;
        if self.peek().kind != TokenKind::Pipe {
            return Some(first);
        }
        let mut pats = vec![first];
        while self.peek().kind == TokenKind::Pipe {
            self.advance();
            pats.push(self.parse_pattern_atom()?);
        }
        Some(Pattern::Or(pats))
    }

    fn parse_pattern_atom(&mut self) -> Option<Pattern> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Some => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Some");
                let inner = self.parse_pattern()?;
                self.expect(TokenKind::RParen, "')'");
                Some(match inner {
                    Pattern::Wildcard => Pattern::OptSome(None),
                    Pattern::Bind(name) => Pattern::OptSome(Some(name)),
                    other => Pattern::OptSomeNested(Box::new(other)),
                })
            }
            TokenKind::None => {
                self.advance();
                Some(Pattern::OptNone)
            }
            TokenKind::Ok => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Ok");
                let inner = self.parse_pattern()?;
                self.expect(TokenKind::RParen, "')'");
                Some(match inner {
                    Pattern::Wildcard => Pattern::ResOk(None),
                    Pattern::Bind(name) => Pattern::ResOk(Some(name)),
                    other => Pattern::ResOkNested(Box::new(other)),
                })
            }
            TokenKind::Err => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Err");
                let inner = self.parse_pattern()?;
                self.expect(TokenKind::RParen, "')'");
                Some(match inner {
                    Pattern::Wildcard => Pattern::ResErr(None),
                    Pattern::Bind(name) => Pattern::ResErr(Some(name)),
                    other => Pattern::ResErrNested(Box::new(other)),
                })
            }
            TokenKind::Int(n) => {
                self.advance();
                Some(Pattern::Int(n))
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Pattern::Str(s))
            }
            TokenKind::Minus => {
                self.advance();
                let next = self.peek().clone();
                match next.kind {
                    TokenKind::Int(n) => {
                        self.advance();
                        Some(Pattern::Int(-n))
                    }
                    TokenKind::UInt(n) if n == (i64::MAX as u64) + 1 => {
                        self.advance();
                        Some(Pattern::Int(i64::MIN))
                    }
                    _ => {
                        self.err(
                            next.span,
                            "expected integer literal after '-' in match pattern",
                        );
                        None
                    }
                }
            }
            TokenKind::Ident(s) if s == "_" => {
                self.advance();
                Some(Pattern::Wildcard)
            }
            TokenKind::Ident(name) => {
                self.advance();
                // Struct destructuring pattern: Point { x, y } or Point { x: px, y: 0 }
                if self.peek().kind == TokenKind::LBrace {
                    self.advance();
                    let mut fields = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                        if self.peek().kind == TokenKind::DotDot {
                            self.advance();
                            if self.peek().kind == TokenKind::Comma {
                                self.advance();
                            }
                            break;
                        }
                        let (fname, _) = self.expect_ident("struct field name")?;
                        let fpat = if self.peek().kind == TokenKind::Colon {
                            self.advance();
                            self.parse_pattern()?
                        } else {
                            Pattern::Bind(fname.clone())
                        };
                        fields.push((fname, fpat));
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBrace, "'}'");
                    return Some(Pattern::Struct { name, fields });
                }
                // Enum variant pattern: Enum.Variant or Enum[T].Variant(pat)
                let type_args = if self.peek().kind == TokenKind::LBracket {
                    self.try_parse_type_args_before(&TokenKind::Dot)
                } else {
                    Vec::new()
                };
                if self.peek().kind == TokenKind::Dot || !type_args.is_empty() {
                    self.expect(TokenKind::Dot, "'.' in enum pattern");
                    let (variant, _) = self.expect_ident("variant name")?;
                    if self.peek().kind == TokenKind::LParen {
                        self.advance();
                        let inner = self.parse_pattern()?;
                        self.expect(TokenKind::RParen, "')'");
                        match inner {
                            Pattern::Wildcard => Some(Pattern::EnumVariant {
                                enum_name: name,
                                type_args,
                                variant,
                                binding: None,
                            }),
                            Pattern::Bind(b) => Some(Pattern::EnumVariant {
                                enum_name: name,
                                type_args,
                                variant,
                                binding: Some(b),
                            }),
                            other => Some(Pattern::EnumVariantNested {
                                enum_name: name,
                                type_args,
                                variant,
                                inner: Box::new(other),
                            }),
                        }
                    } else {
                        Some(Pattern::EnumVariant {
                            enum_name: name,
                            type_args,
                            variant,
                            binding: None,
                        })
                    }
                } else {
                    Some(Pattern::Bind(name))
                }
            }
            _ => {
                self.err(tok.span, "expected match pattern");
                None
            }
        }
    }

    #[allow(dead_code)]
    fn parse_pat_binding(&mut self) -> Option<String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                if s == "_" { None } else { Some(s) }
            }
            _ => {
                self.err(tok.span, "expected pattern binding identifier or '_'");
                None
            }
        }
    }

    fn parse_expr_no_struct(&mut self) -> Option<Expr> {
        let prev = self.no_struct_lit;
        self.no_struct_lit = true;
        let res = self.parse_expr();
        self.no_struct_lit = prev;
        res
    }

    /// Parses zero or more loop `invariant <expr>` clauses (comma-separated
    /// expressions within one clause are also accepted).
    fn parse_loop_invariants(&mut self) -> Option<Vec<Expr>> {
        let mut invs = Vec::new();
        while matches!(self.peek().kind, TokenKind::Ident(ref s) if s == "invariant") {
            self.advance();
            loop {
                invs.push(self.parse_expr_no_struct()?);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        Some(invs)
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        let sp = self.peek().span;
        match self.peek().kind.clone() {
            TokenKind::Let => {
                self.advance();
                let mutable = if self.peek().kind == TokenKind::Mut {
                    self.advance();
                    true
                } else {
                    false
                };
                let (name, _) = self.expect_ident("variable name")?;
                let ty = if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    self.parse_type()
                } else {
                    None
                };
                self.expect(TokenKind::Eq, "'='");
                let value = self.parse_expr()?;
                Some(Stmt::Let {
                    mutable,
                    name,
                    ty,
                    value,
                    span: sp,
                })
            }
            TokenKind::If => {
                self.advance();
                let cond = self.parse_expr_no_struct()?;
                let then_body = self.parse_block().unwrap_or_default();
                let else_body = if self.peek().kind == TokenKind::Else {
                    self.advance();
                    if self.peek().kind == TokenKind::If {
                        vec![self.parse_stmt()?]
                    } else {
                        self.parse_block().unwrap_or_default()
                    }
                } else {
                    Vec::new()
                };
                Some(Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    span: sp,
                })
            }
            TokenKind::While => {
                self.advance();
                let cond = self.parse_expr_no_struct()?;
                let invariants = self.parse_loop_invariants()?;
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::While {
                    cond,
                    invariants,
                    body,
                    span: sp,
                })
            }
            TokenKind::For => {
                self.advance();
                let (var, val_var) = if self.peek().kind == TokenKind::LParen {
                    self.advance();
                    let (k, _) = self.expect_ident("key variable")?;
                    self.expect(TokenKind::Comma, "',' in 'for (k, v) in ...'");
                    let (v, _) = self.expect_ident("value variable")?;
                    self.expect(TokenKind::RParen, "')' after tuple pattern");
                    (k, Some(v))
                } else {
                    let (v, _) = self.expect_ident("loop variable")?;
                    (v, None)
                };
                self.expect(TokenKind::In, "'in'");
                let iter = self.parse_expr_no_struct()?;
                let invariants = self.parse_loop_invariants()?;
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::For {
                    var,
                    val_var,
                    iter,
                    invariants,
                    body,
                    span: sp,
                })
            }
            TokenKind::Match => {
                self.advance();
                let scrutinee = self.parse_expr_no_struct()?;
                self.expect(TokenKind::LBrace, "'{'");
                let mut arms = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let arm_sp = self.peek().span;
                    let pat = self.parse_pattern()?;
                    let guard = if self.peek().kind == TokenKind::If {
                        self.advance();
                        Some(self.parse_expr_no_struct()?)
                    } else {
                        None
                    };
                    self.expect(TokenKind::FatArrow, "'=>'");
                    let body = if self.peek().kind == TokenKind::LBrace {
                        self.parse_block().unwrap_or_default()
                    } else if let Some(s) = self.parse_stmt() {
                        vec![s]
                    } else {
                        Vec::new()
                    };
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    }
                    arms.push(MatchArm {
                        pattern: pat,
                        guard,
                        body,
                        span: arm_sp,
                    });
                }
                self.expect(TokenKind::RBrace, "'}'");
                Some(Stmt::Match {
                    scrutinee,
                    arms,
                    span: sp,
                })
            }
            TokenKind::Scope => {
                self.advance();
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::Scope { body, span: sp })
            }
            TokenKind::Ident(ref s) if s == "mock" && self.looks_like_mock_stmt() => {
                self.advance();
                let capability = if self.peek().kind != TokenKind::LBrace {
                    self.parse_capability()
                } else {
                    None
                };
                self.expect(TokenKind::LBrace, "'{'");
                let mut handlers = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let h_sp = self.peek().span;
                    let (op_name, _) = self.expect_ident("mock operation name")?;
                    self.expect(TokenKind::Colon, "':'");
                    let handler = self.parse_expr()?;
                    handlers.push(MockHandler {
                        op_name,
                        handler,
                        span: h_sp,
                    });
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace, "'}'");
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::Mock {
                    capability,
                    handlers,
                    body,
                    span: sp,
                })
            }
            TokenKind::Spawn => {
                self.advance();
                let (callee, _) = self.expect_ident("function name after 'spawn'")?;
                self.expect(TokenKind::LParen, "'(' after spawn callee");
                let args = self.parse_arg_list();
                Some(Stmt::Spawn {
                    callee,
                    args,
                    span: sp,
                })
            }
            TokenKind::Return => {
                self.advance();
                let value = if matches!(
                    self.peek().kind,
                    TokenKind::RBrace | TokenKind::Semi | TokenKind::Comma | TokenKind::Eof
                ) {
                    None
                } else {
                    self.parse_expr()
                };
                Some(Stmt::Return { value, span: sp })
            }
            TokenKind::Continue => {
                self.advance();
                Some(Stmt::Continue { span: sp })
            }
            TokenKind::Break => {
                self.advance();
                Some(Stmt::Break { span: sp })
            }
            TokenKind::Ident(name)
                if self.peek_next().kind == TokenKind::Eq
                    || compound_op(&self.peek_next().kind).is_some() =>
            {
                self.advance();
                let op_tok = self.advance().clone();
                let op = compound_op(&op_tok.kind);
                let mut value = self.parse_expr()?;
                if let Some(op) = op {
                    let place = Expr {
                        kind: ExprKind::Ident(name.clone()),
                        span: sp,
                    };
                    value = compound_value(op, place, value, op_tok.span);
                }
                Some(Stmt::Assign {
                    name,
                    value,
                    op,
                    span: sp,
                })
            }
            TokenKind::Ident(object) if self.looks_like_field_assign() => {
                self.advance();
                let mut fields = Vec::new();
                let mut place = Expr {
                    kind: ExprKind::Ident(object.clone()),
                    span: sp,
                };
                while self.peek().kind == TokenKind::Dot {
                    let dot = self.advance().span;
                    let (field, _) = self.expect_ident("field name after '.'")?;
                    place = Expr {
                        kind: ExprKind::FieldAccess {
                            object: Box::new(place),
                            field: field.clone(),
                        },
                        span: dot,
                    };
                    fields.push(field);
                }
                let op_tok = self.peek().clone();
                let op = compound_op(&op_tok.kind);
                if op.is_some() {
                    self.advance();
                } else if !self.expect(TokenKind::Eq, "'=' after field path") {
                    return None;
                }
                let mut value = self.parse_expr()?;
                if let Some(op) = op {
                    value = compound_value(op, place, value, op_tok.span);
                }
                Some(Stmt::FieldAssign {
                    object,
                    fields,
                    value,
                    op,
                    span: sp,
                })
            }
            _ => {
                let expr = self.parse_expr()?;
                if self.peek().kind == TokenKind::Eq && is_index_place(&expr) {
                    self.advance();
                    let value = self.parse_expr()?;
                    return Some(Stmt::IndexAssign {
                        target: expr,
                        value,
                        op: None,
                        span: sp,
                    });
                }
                if let Some(op) = compound_op(&self.peek().kind) {
                    let op_span = self.advance().span;
                    let rhs = self.parse_expr()?;
                    if !is_index_place(&expr) {
                        self.err(
                            op_span,
                            "compound assignment needs a variable, field or element on the left",
                        );
                        return Some(Stmt::Expr { expr, span: sp });
                    }
                    let value = compound_value(op, expr.clone(), rhs, op_span);
                    return Some(Stmt::IndexAssign {
                        target: expr,
                        value,
                        op: Some(op),
                        span: sp,
                    });
                }
                Some(Stmt::Expr { expr, span: sp })
            }
        }
    }

    fn looks_like_mock_stmt(&self) -> bool {
        if self.peek_at(1).kind == TokenKind::LBrace {
            return true;
        }
        if matches!(self.peek_at(1).kind, TokenKind::Ident(_)) {
            let mut idx = 2;
            if self.peek_at(idx).kind == TokenKind::Dot
                && matches!(self.peek_at(idx + 1).kind, TokenKind::Ident(_))
            {
                idx += 2;
            }
            if self.peek_at(idx).kind == TokenKind::LParen
                && matches!(self.peek_at(idx + 1).kind, TokenKind::Str(_))
                && self.peek_at(idx + 2).kind == TokenKind::RParen
            {
                idx += 3;
            }
            return self.peek_at(idx).kind == TokenKind::LBrace;
        }
        false
    }

    fn looks_like_field_assign(&self) -> bool {
        let mut i = 1;
        let mut saw_field = false;
        while self.peek_at(i).kind == TokenKind::Dot {
            if !matches!(self.peek_at(i + 1).kind, TokenKind::Ident(_)) {
                return false;
            }
            saw_field = true;
            i += 2;
        }
        let next = &self.peek_at(i).kind;
        saw_field && (*next == TokenKind::Eq || compound_op(next).is_some())
    }

    fn parse_expr(&mut self) -> Option<Expr> {
        self.parse_range()
    }

    fn parse_range(&mut self) -> Option<Expr> {
        let start = self.parse_or()?;
        let inclusive = match self.peek().kind {
            TokenKind::DotDot => false,
            TokenKind::DotDotEq => true,
            _ => return Some(start),
        };
        let sp = self.peek().span;
        self.advance();
        let end = self.parse_or()?;
        Some(Expr {
            kind: ExprKind::Range {
                start: Box::new(start),
                end: Box::new(end),
                inclusive,
            },
            span: sp,
        })
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut left = self.parse_and()?;
        while self.peek().kind == TokenKind::OrOr {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_and()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<Expr> {
        let mut left = self.parse_bitor()?;
        while self.peek().kind == TokenKind::AndAnd {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_bitor()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_bitor(&mut self) -> Option<Expr> {
        let mut left = self.parse_bitxor()?;
        while self.peek().kind == TokenKind::Pipe {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_bitxor()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitOr,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_bitxor(&mut self) -> Option<Expr> {
        let mut left = self.parse_bitand()?;
        while self.peek().kind == TokenKind::Caret {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_bitand()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitXor,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_bitand(&mut self) -> Option<Expr> {
        let mut left = self.parse_eq()?;
        while self.peek().kind == TokenKind::Amp {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_eq()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitAnd,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_eq(&mut self) -> Option<Expr> {
        let mut left = self.parse_cmp()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_cmp()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_cmp(&mut self) -> Option<Expr> {
        let mut left = self.parse_shift()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_shift()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_shift(&mut self) -> Option<Expr> {
        let mut left = self.parse_add()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Shl => BinOp::Shl,
                TokenKind::Shr => BinOp::Shr,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_add()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_add(&mut self) -> Option<Expr> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_mul()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_cast(&mut self) -> Option<Expr> {
        let mut expr = self.parse_unary()?;
        while matches!(&self.peek().kind, TokenKind::Ident(s) if s == "as") {
            let sp = self.peek().span;
            self.advance();
            let target_ty = self.parse_type()?;
            expr = Expr {
                kind: ExprKind::Cast {
                    expr: Box::new(expr),
                    target_ty,
                },
                span: sp,
            };
        }
        Some(expr)
    }

    fn parse_mul(&mut self) -> Option<Expr> {
        let mut left = self.parse_cast()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_cast()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        let sp = self.peek().span;
        match self.peek().kind {
            TokenKind::Bang => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Tilde => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::BitNot,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Spawn => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Spawn(Box::new(expr)),
                    span: sp,
                })
            }
            TokenKind::Await => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Await(Box::new(expr)),
                    span: sp,
                })
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Option<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    let sp = self.peek().span;
                    self.advance();
                    let (member, _) = self.expect_ident("field or method name")?;
                    if self.peek().kind == TokenKind::LParen {
                        self.advance();
                        let args = self.parse_arg_list();
                        expr = Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(expr),
                                method: member,
                                args,
                            },
                            span: sp,
                        };
                    } else {
                        expr = Expr {
                            kind: ExprKind::FieldAccess {
                                object: Box::new(expr),
                                field: member,
                            },
                            span: sp,
                        };
                    }
                }
                TokenKind::LBracket => {
                    let sp = self.peek().span;
                    self.advance();
                    let index = self.parse_expr()?;
                    self.expect(TokenKind::RBracket, "']'");
                    let object = Box::new(expr);
                    let kind = match index.kind {
                        ExprKind::Range {
                            start,
                            end,
                            inclusive: false,
                        } => ExprKind::MethodCall {
                            receiver: object,
                            method: SLICE_METHOD.to_string(),
                            args: vec![*start, *end],
                        },
                        kind => ExprKind::Index {
                            object,
                            index: Box::new(Expr { kind, ..index }),
                        },
                    };
                    expr = Expr { kind, span: sp };
                }
                TokenKind::Question => {
                    let sp = self.peek().span;
                    self.advance();
                    expr = Expr {
                        kind: ExprKind::Try(Box::new(expr)),
                        span: sp,
                    };
                }
                _ => break,
            }
        }
        Some(expr)
    }

    fn parse_arg_list(&mut self) -> Vec<Expr> {
        let mut args = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if let Some(a) = self.parse_expr() {
                args.push(a);
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
        args
    }

    /// `if` in value position. Each branch is one expression and `else` is required.
    fn parse_if_expr(&mut self) -> Option<Expr> {
        let span = self.advance().span;
        let cond = self.parse_expr_no_struct()?;
        let then_expr = self.parse_branch_expr()?;
        if self.peek().kind != TokenKind::Else {
            let sp = self.peek().span;
            self.err(sp, "an if expression needs an 'else' branch");
            return None;
        }
        self.advance();
        let else_expr = if self.peek().kind == TokenKind::If {
            self.parse_if_expr()?
        } else {
            self.parse_branch_expr()?
        };
        Some(Expr {
            kind: ExprKind::If {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            },
            span,
        })
    }

    fn parse_branch_expr(&mut self) -> Option<Expr> {
        if !self.expect(TokenKind::LBrace, "'{'") {
            return None;
        }
        // Inside braces a struct literal cannot be mistaken for a block.
        let prev = std::mem::replace(&mut self.no_struct_lit, false);
        let expr = self.parse_expr();
        self.no_struct_lit = prev;
        if !self.expect(
            TokenKind::RBrace,
            "'}' (each branch of an if expression is a single expression)",
        ) {
            return None;
        }
        expr
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Int(n),
                    span: tok.span,
                })
            }
            TokenKind::UInt(n) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::UInt(n),
                    span: tok.span,
                })
            }
            TokenKind::Float(f) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Float(f),
                    span: tok.span,
                })
            }
            TokenKind::True => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(true),
                    span: tok.span,
                })
            }
            TokenKind::False => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(false),
                    span: tok.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Str(s),
                    span: tok.span,
                })
            }
            TokenKind::FStr(raw) => {
                self.advance();
                let chars: Vec<char> = raw.chars().collect();
                let mut parts = Vec::new();
                let mut lit = String::new();
                let mut idx = 0;
                while idx < chars.len() {
                    if chars[idx] == '{' {
                        if idx + 1 < chars.len() && chars[idx + 1] == '{' {
                            lit.push('{');
                            idx += 2;
                            continue;
                        }
                        if !lit.is_empty() {
                            parts.push(FStrPart::Literal(std::mem::take(&mut lit)));
                        }
                        idx += 1;
                        let expr_start = idx;
                        let mut depth = 1usize;
                        while idx < chars.len() && depth > 0 {
                            if chars[idx] == '"' {
                                idx += 1;
                                while idx < chars.len() {
                                    if chars[idx] == '\\' && idx + 1 < chars.len() {
                                        idx += 2;
                                        continue;
                                    }
                                    let done = chars[idx] == '"';
                                    idx += 1;
                                    if done {
                                        break;
                                    }
                                }
                                continue;
                            }
                            if chars[idx] == '{' {
                                depth += 1;
                                idx += 1;
                            } else if chars[idx] == '}' {
                                depth -= 1;
                                if depth > 0 {
                                    idx += 1;
                                }
                            } else {
                                idx += 1;
                            }
                        }
                        if depth != 0 {
                            self.err(tok.span, "unclosed '{' in f-string");
                            return None;
                        }
                        let expr_src: String = chars[expr_start..idx].iter().collect();
                        idx += 1;
                        if expr_src.trim().is_empty() {
                            self.err(tok.span, "empty '{}' expression in f-string");
                            return None;
                        }
                        let mut sub_tokens = match crate::lexer::tokenize(&self.file, &expr_src) {
                            Ok(t) => t,
                            Err(mut ds) => {
                                self.diags.append(&mut ds);
                                return None;
                            }
                        };
                        for t in &mut sub_tokens {
                            if t.span.line == 1 {
                                t.span.col = tok.span.col + 2 + expr_start + t.span.col - 1;
                            }
                            t.span.line = tok.span.line + t.span.line - 1;
                        }
                        let mut sub_parser = Parser {
                            file: self.file.clone(),
                            tokens: &sub_tokens,
                            pos: 0,
                            diags: Vec::new(),
                            no_struct_lit: false,
                        };
                        let expr = sub_parser.parse_expr();
                        if !sub_parser.diags.is_empty() {
                            self.diags.append(&mut sub_parser.diags);
                            return None;
                        }
                        let expr = expr?;
                        if !matches!(sub_parser.peek().kind, TokenKind::Eof) {
                            let sp = sub_parser.peek().span;
                            self.err(sp, "unexpected trailing tokens in f-string expression");
                            return None;
                        }
                        parts.push(FStrPart::Expr(expr));
                    } else if chars[idx] == '}' {
                        if idx + 1 < chars.len() && chars[idx + 1] == '}' {
                            lit.push('}');
                            idx += 2;
                            continue;
                        }
                        self.err(tok.span, "single '}' in f-string; use '}}' for a literal brace");
                        return None;
                    } else {
                        lit.push(chars[idx]);
                        idx += 1;
                    }
                }
                if !lit.is_empty() {
                    parts.push(FStrPart::Literal(lit));
                }
                Some(Expr {
                    kind: ExprKind::FStr(parts),
                    span: tok.span,
                })
            }
            TokenKind::Some => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Some");
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(Expr {
                    kind: ExprKind::OptSome(Box::new(inner)),
                    span: tok.span,
                })
            }
            TokenKind::None => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::OptNone,
                    span: tok.span,
                })
            }
            TokenKind::Ok => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Ok");
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(Expr {
                    kind: ExprKind::ResOk(Box::new(inner)),
                    span: tok.span,
                })
            }
            TokenKind::Err => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Err");
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(Expr {
                    kind: ExprKind::ResErr(Box::new(inner)),
                    span: tok.span,
                })
            }
            TokenKind::LBracket => {
                self.advance();
                let mut elems = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                    if let Some(e) = self.parse_expr() {
                        elems.push(e);
                    }
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBracket, "']'");
                Some(Expr {
                    kind: ExprKind::VecLit {
                        elem_ty: None,
                        elems,
                    },
                    span: tok.span,
                })
            }
            TokenKind::Fn => {
                self.advance();
                self.expect(TokenKind::LParen, "'('");
                let mut params = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                    let (pname, psp) = self.expect_ident("parameter name")?;
                    self.expect(TokenKind::Colon, "':'");
                    let pty = self.parse_type()?;
                    params.push(Param {
                        name: pname,
                        ty: pty,
                        span: psp,
                    });
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RParen, "')'");
                let ret_ty = if self.peek().kind == TokenKind::Arrow {
                    self.advance();
                    self.parse_type()?
                } else {
                    Type::Unit
                };
                let mut uses = Vec::new();
                if self.peek().kind == TokenKind::Uses {
                    self.advance();
                    self.expect(TokenKind::LBracket, "'['");
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        if let Some(cap) = self.parse_capability() {
                            uses.push(cap);
                        }
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    uses.sort();
                    uses.dedup();
                }
                let body = self.parse_block()?;
                Some(Expr {
                    kind: ExprKind::Closure {
                        params,
                        ret_ty,
                        uses,
                        body,
                    },
                    span: tok.span,
                })
            }
            // --- Wave 13 Track 3: Higher-Order & Closures ---
            // Inline lambda syntax: |x| expr, |a, b| expr, |x: T| -> U { ... }, || expr
            TokenKind::Pipe | TokenKind::OrOr => {
                let is_empty = tok.kind == TokenKind::OrOr;
                self.advance();
                let mut params = Vec::new();
                if !is_empty {
                    while !matches!(self.peek().kind, TokenKind::Pipe | TokenKind::Eof) {
                        let (pname, psp) = self.expect_ident("lambda parameter name")?;
                        let pty = if self.peek().kind == TokenKind::Colon {
                            self.advance();
                            self.parse_type()?
                        } else {
                            Type::infer()
                        };
                        params.push(Param {
                            name: pname,
                            ty: pty,
                            span: psp,
                        });
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::Pipe, "'|'");
                }
                let ret_ty = if self.peek().kind == TokenKind::Arrow {
                    self.advance();
                    self.parse_type()?
                } else {
                    Type::infer()
                };
                let body = if self.peek().kind == TokenKind::LBrace {
                    self.parse_block()?
                } else {
                    let body_expr = self.parse_expr()?;
                    let bsp = body_expr.span;
                    vec![Stmt::Return {
                        value: Some(body_expr),
                        span: bsp,
                    }]
                };
                Some(Expr {
                    kind: ExprKind::Closure {
                        params,
                        ret_ty,
                        uses: Vec::new(),
                        body,
                    },
                    span: tok.span,
                })
            }
            TokenKind::If => self.parse_if_expr(),
            TokenKind::Match => {
                self.advance();
                let scrutinee = self.parse_expr_no_struct()?;
                self.expect(TokenKind::LBrace, "'{'");
                let mut arms = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let arm_sp = self.peek().span;
                    let pattern = self.parse_pattern()?;
                    let guard = if self.peek().kind == TokenKind::If {
                        self.advance();
                        Some(self.parse_expr_no_struct()?)
                    } else {
                        None
                    };
                    self.expect(TokenKind::FatArrow, "'=>'");
                    let expr = self.parse_expr()?;
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    }
                    arms.push(MatchExprArm {
                        pattern,
                        guard,
                        expr,
                        span: arm_sp,
                    });
                }
                self.expect(TokenKind::RBrace, "'}'");
                Some(Expr {
                    kind: ExprKind::MatchExpr {
                        scrutinee: Box::new(scrutinee),
                        arms,
                    },
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                // Typed empty map constructor: map[K, V]()
                if name == "map" && self.peek().kind == TokenKind::LBracket {
                    self.advance();
                    let key_ty = self.parse_type()?;
                    self.expect(TokenKind::Comma, "',' in map[K, V]()");
                    let val_ty = self.parse_type()?;
                    self.expect(TokenKind::RBracket, "']'");
                    self.expect(TokenKind::LParen, "'('");
                    self.expect(TokenKind::RParen, "')'");
                    return Some(Expr {
                        kind: ExprKind::MapLit { key_ty, val_ty },
                        span: tok.span,
                    });
                }
                // Typed empty vec constructor: vec[T]()
                if name == "vec" && self.peek().kind == TokenKind::LBracket {
                    self.advance();
                    let elem_ty = self.parse_type()?;
                    self.expect(TokenKind::RBracket, "']'");
                    self.expect(TokenKind::LParen, "'('");
                    self.expect(TokenKind::RParen, "')'");
                    return Some(Expr {
                        kind: ExprKind::VecLit {
                            elem_ty: Some(elem_ty),
                            elems: Vec::new(),
                        },
                        span: tok.span,
                    });
                }
                // Struct literal: Name { field: expr, ... } or Name[T, ...] { field: expr, ... }
                let struct_type_args = if !self.no_struct_lit
                    && name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                {
                    self.try_parse_type_args_before(&TokenKind::LBrace)
                } else {
                    Vec::new()
                };
                if !self.no_struct_lit
                    && self.peek().kind == TokenKind::LBrace
                    && name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                {
                    self.advance();
                    let mut fields = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                        let (fname, _) = self.expect_ident("field name")?;
                        self.expect(TokenKind::Colon, "':'");
                        let val = self.parse_expr()?;
                        fields.push((fname, val));
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else if !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                            let sp = self.peek().span;
                            self.err(sp, "expected ',' after struct field (or '}' to close struct)");
                            if !matches!(self.peek().kind, TokenKind::Ident(_)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBrace, "'}'");
                    return Some(Expr {
                        kind: ExprKind::StructLit {
                            name,
                            type_args: struct_type_args,
                            fields,
                        },
                        span: tok.span,
                    });
                }
                // Enum literal: EnumName.Variant or EnumName[T, ...].Variant(expr)
                let enum_type_args = if name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                    self.try_parse_type_args_before(&TokenKind::Dot)
                } else {
                    Vec::new()
                };
                if name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                    && self.peek().kind == TokenKind::Dot
                {
                    self.advance();
                    let (variant, _) = self.expect_ident("variant name")?;
                    let payload = if self.peek().kind == TokenKind::LParen {
                        self.advance();
                        let val = self.parse_expr()?;
                        self.expect(TokenKind::RParen, "')'");
                        Some(Box::new(val))
                    } else {
                        None
                    };
                    return Some(Expr {
                        kind: ExprKind::EnumLit {
                            enum_name: name,
                            type_args: enum_type_args,
                            variant,
                            payload,
                        },
                        span: tok.span,
                    });
                }
                // Function call: name(args...)
                if self.peek().kind == TokenKind::LParen {
                    self.advance();
                    let args = self.parse_arg_list();
                    Some(Expr {
                        kind: ExprKind::Call { callee: name, args },
                        span: tok.span,
                    })
                } else {
                    Some(Expr {
                        kind: ExprKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            TokenKind::LParen => {
                self.advance();
                let prev = self.no_struct_lit;
                self.no_struct_lit = false;
                let expr = self.parse_expr()?;
                self.no_struct_lit = prev;
                self.expect(TokenKind::RParen, "')'");
                Some(expr)
            }
            _ => {
                self.err(tok.span, "expected expression");
                None
            }
        }
    }
}

pub fn pattern_to_string(pat: &Pattern) -> String {
    match pat {
        Pattern::EnumVariant {
            enum_name,
            type_args,
            variant,
            binding,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            match binding {
                Some(b) => format!("{}{}.{}({})", enum_name, ta, variant, b),
                None => format!("{}{}.{}", enum_name, ta, variant),
            }
        }
        Pattern::EnumVariantNested {
            enum_name,
            type_args,
            variant,
            inner,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            format!("{}{}.{}({})", enum_name, ta, variant, pattern_to_string(inner))
        }
        Pattern::OptSome(b) => match b {
            Some(name) => format!("Some({})", name),
            None => "Some(_)".to_string(),
        },
        Pattern::OptSomeNested(inner) => format!("Some({})", pattern_to_string(inner)),
        Pattern::OptNone => "None".to_string(),
        Pattern::ResOk(b) => match b {
            Some(name) => format!("Ok({})", name),
            None => "Ok(_)".to_string(),
        },
        Pattern::ResOkNested(inner) => format!("Ok({})", pattern_to_string(inner)),
        Pattern::ResErr(b) => match b {
            Some(name) => format!("Err({})", name),
            None => "Err(_)".to_string(),
        },
        Pattern::ResErrNested(inner) => format!("Err({})", pattern_to_string(inner)),
        Pattern::Int(n) => n.to_string(),
        Pattern::Str(s) => format!("{:?}", s),
        Pattern::Bind(name) => name.clone(),
        Pattern::Struct { name, fields } => {
            let fs: Vec<String> = fields
                .iter()
                .map(|(fname, fpat)| match fpat {
                    Pattern::Bind(b) if b == fname => fname.clone(),
                    _ => format!("{}: {}", fname, pattern_to_string(fpat)),
                })
                .collect();
            format!("{} {{ {} }}", name, fs.join(", "))
        }
        Pattern::Or(pats) => pats
            .iter()
            .map(pattern_to_string)
            .collect::<Vec<_>>()
            .join(" | "),
        Pattern::Wildcard => "_".to_string(),
    }
}

fn parenthesized(expr: &Expr) -> String {
    format!("({})", expr_to_string(expr))
}

/// Prints an operand of a binary or unary operator that binds with `prec`.
fn operand_to_string(expr: &Expr, prec: u8, is_right: bool) -> String {
    let needs_parens = match &expr.kind {
        // Every binary operator is left-associative.
        ExprKind::Binary { op, .. } => {
            op.precedence() < prec || (is_right && op.precedence() == prec)
        }
        ExprKind::If { .. } | ExprKind::MatchExpr { .. } | ExprKind::Closure { .. } => true,
        _ => false,
    };
    if needs_parens {
        parenthesized(expr)
    } else {
        expr_to_string(expr)
    }
}

/// Prints the expression before a `.field`, `.method()`, `[index]` or `?`.
fn postfix_base_to_string(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Binary { .. }
        | ExprKind::Unary { .. }
        | ExprKind::Cast { .. }
        | ExprKind::If { .. }
        | ExprKind::MatchExpr { .. }
        | ExprKind::Closure { .. } => parenthesized(expr),
        _ => expr_to_string(expr),
    }
}

fn compound_op(kind: &TokenKind) -> Option<BinOp> {
    match kind {
        TokenKind::PlusEq => Some(BinOp::Add),
        TokenKind::MinusEq => Some(BinOp::Sub),
        TokenKind::StarEq => Some(BinOp::Mul),
        TokenKind::SlashEq => Some(BinOp::Div),
        TokenKind::PercentEq => Some(BinOp::Mod),
        _ => None,
    }
}

fn compound_value(op: BinOp, place: Expr, rhs: Expr, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Binary {
            op,
            left: Box::new(place),
            right: Box::new(rhs),
        },
        span,
    }
}

/// Whether `expr` names a place reached through at least one index, such as `v[i]` or `v[i].name`.
fn is_index_place(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Index { .. } => true,
        ExprKind::FieldAccess { object, .. } => is_index_place(object),
        _ => false,
    }
}

pub fn expr_to_string(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Int(n) => n.to_string(),
        ExprKind::Spawn(inner) => format!("spawn {}", expr_to_string(inner)),
        ExprKind::Await(inner) => format!("await {}", expr_to_string(inner)),
        ExprKind::UInt(n) => n.to_string(),
        ExprKind::Float(f) => f.clone(),
        ExprKind::Bool(b) => b.to_string(),
        ExprKind::Str(s) => format!("\"{}\"", escape_str(s)),
        ExprKind::FStr(parts) => {
            let mut out = String::from("f\"");
            for part in parts {
                match part {
                    FStrPart::Literal(s) => {
                        let esc = escape_str(s).replace('{', "{{").replace('}', "}}");
                        out.push_str(&esc);
                    }
                    FStrPart::Expr(e) => {
                        out.push('{');
                        out.push_str(&expr_to_string(e));
                        out.push('}');
                    }
                }
            }
            out.push('"');
            out
        }
        ExprKind::Ident(s) => s.clone(),
        ExprKind::Cast { expr, target_ty } => {
            format!("({} as {})", expr_to_string(expr), target_ty.display())
        }
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
                UnaryOp::BitNot => "~",
            };
            format!("{}{}", sym, operand_to_string(expr, u8::MAX, false))
        }
        ExprKind::Binary { op, left, right } => {
            format!(
                "{} {} {}",
                operand_to_string(left, op.precedence(), false),
                op.symbol(),
                operand_to_string(right, op.precedence(), true)
            )
        }
        ExprKind::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(expr_to_string).collect();
            format!("{}({})", callee, a.join(", "))
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            let fs: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{}: {}", k, expr_to_string(v)))
                .collect();
            format!("{}{} {{ {} }}", name, ta, fs.join(", "))
        }
        ExprKind::EnumLit {
            enum_name,
            type_args,
            variant,
            payload,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            match payload {
                Some(p) => format!("{}{}.{}({})", enum_name, ta, variant, expr_to_string(p)),
                None => format!("{}{}.{}", enum_name, ta, variant),
            }
        }
        ExprKind::FieldAccess { object, field } => {
            format!("{}.{}", postfix_base_to_string(object), field)
        }
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            let a: Vec<String> = args.iter().map(expr_to_string).collect();
            if method == SLICE_METHOD {
                format!("{}[{}]", postfix_base_to_string(receiver), a.join(".."))
            } else {
                format!("{}.{}({})", postfix_base_to_string(receiver), method, a.join(", "))
            }
        }
        ExprKind::Index { object, index } => {
            format!("{}[{}]", postfix_base_to_string(object), expr_to_string(index))
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if elems.is_empty() {
                if let Some(t) = elem_ty {
                    return format!("vec[{}]()", t.display());
                }
            }
            let es: Vec<String> = elems.iter().map(expr_to_string).collect();
            format!("[{}]", es.join(", "))
        }
        ExprKind::MapLit { key_ty, val_ty } => format!("map[{}, {}]()", key_ty.display(), val_ty.display()),
        ExprKind::Range {
            start,
            end,
            inclusive,
        } => {
            let op = if *inclusive { "..=" } else { ".." };
            format!("{}{}{}", expr_to_string(start), op, expr_to_string(end))
        }
        ExprKind::OptSome(inner) => format!("Some({})", expr_to_string(inner)),
        ExprKind::OptNone => "None".to_string(),
        ExprKind::ResOk(inner) => format!("Ok({})", expr_to_string(inner)),
        ExprKind::ResErr(inner) => format!("Err({})", expr_to_string(inner)),
        ExprKind::Try(inner) => format!("{}?", postfix_base_to_string(inner)),
        ExprKind::Closure { .. } => crate::fmt::closure_to_string(expr),
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            let tail = match else_expr.kind {
                ExprKind::If { .. } => expr_to_string(else_expr),
                _ => format!("{{ {} }}", expr_to_string(else_expr)),
            };
            format!(
                "if {} {{ {} }} else {tail}",
                expr_to_string(cond),
                expr_to_string(then_expr)
            )
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            let a: Vec<String> = arms
                .iter()
                .map(|arm| {
                    format!(
                        "{} => {}",
                        pattern_to_string(&arm.pattern),
                        expr_to_string(&arm.expr)
                    )
                })
                .collect();
            format!("match {} {{ {} }}", expr_to_string(scrutinee), a.join(", "))
        }
    }
}

pub fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;

    fn parse_src(src: &str) -> Result<Module, Vec<Diagnostic>> {
        let tokens = tokenize("test.isr", src).expect("lex failed");
        parse_module("test.isr", &tokens)
    }

    #[test]
    fn test_while_and_for_with_invariant() {
        let m = parse_src(
            r#"
mod inv_parse
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    while i < 10 invariant i >= 0 {
        i = i + 1
    }
    for x in xs invariant x >= 0 {
        i = i + x
    }
    i
}
"#,
        )
        .expect("parse failed");

        let body = &m.functions[0].body;
        match &body[1] {
            Stmt::While { invariants, .. } => assert_eq!(invariants.len(), 1),
            other => panic!("expected While, got {:?}", other),
        }
        match &body[2] {
            Stmt::For { invariants, .. } => assert_eq!(invariants.len(), 1),
            other => panic!("expected For, got {:?}", other),
        }
    }

    #[test]
    fn test_multiple_loop_invariants_parse_and_format() {
        let src = r#"
mod inv_multi
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    while i < 10 invariant i >= 0 invariant i <= 10 {
        i = i + 1
    }
    for x in 0..10 invariant x >= 0, x < 10 {
        i = i + x
    }
    i
}
"#;
        let m = parse_src(src).expect("parse failed");
        let body = &m.functions[0].body;
        match &body[1] {
            Stmt::While { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected While, got {:?}", other),
        }
        match &body[2] {
            Stmt::For { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected For, got {:?}", other),
        }
        let formatted = crate::fmt::format_source(src, &m).expect("formatting must succeed");
        let m2 = parse_src(&formatted).expect("formatted source must re-parse");
        match &m2.functions[0].body[1] {
            Stmt::While { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected While after fmt, got {:?}", other),
        }
        match &m2.functions[0].body[2] {
            Stmt::For { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected For after fmt, got {:?}", other),
        }
    }

    #[test]
    fn test_while_and_for_without_invariant_backcompat() {
        let m = parse_src(
            r#"
mod inv_none
fn f(xs: vec[i64], invariant: bool) -> i64 {
    let mut i = 0
    while invariant {
        i = i + 1
    }
    for x in xs {
        i = i + x
    }
    i
}
"#,
        )
        .expect("parse failed");

        let body = &m.functions[0].body;
        match &body[1] {
            Stmt::While { invariants, .. } => assert!(invariants.is_empty()),
            other => panic!("expected While, got {:?}", other),
        }
        match &body[2] {
            Stmt::For { invariants, .. } => assert!(invariants.is_empty()),
            other => panic!("expected For, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_derive_json_and_preserve_no_heap() {
        let m = parse_src(
            r#"
mod derive_json_test

#[derive(Json)]
struct User {
    id: i64,
    name: str,
}

@derive(Json)
struct Config {
    enabled: bool,
}

#[no_heap]
#[derive(Json,)]
struct StackedA {
    x: i64,
}

@no_heap
@derive(Json)
struct StackedB {
    y: i64,
}

#[no_heap]
fn pure_add(a: i64, b: i64) -> i64 {
    a + b
}

@no_heap
fn pure_sub(a: i64, b: i64) -> i64 {
    a - b
}
"#,
        )
        .expect("parse failed");

        assert_eq!(m.structs.len(), 4);
        assert_eq!(m.structs[0].name, "User");
        assert_eq!(m.structs[0].derives, vec!["Json".to_string()]);
        assert_eq!(m.structs[1].name, "Config");
        assert_eq!(m.structs[1].derives, vec!["Json".to_string()]);
        assert_eq!(m.structs[2].name, "StackedA");
        assert_eq!(m.structs[2].derives, vec!["Json".to_string()]);
        assert_eq!(m.structs[3].name, "StackedB");
        assert_eq!(m.structs[3].derives, vec!["Json".to_string()]);

        assert_eq!(m.functions.len(), 2);
        assert!(m.functions[0].is_no_heap);
        assert!(m.functions[1].is_no_heap);
    }

    #[test]
    fn test_parse_derive_on_fn_rejected() {
        let diags = parse_src(
            r#"
mod derive_bad
#[derive(Json)]
fn nope() -> i64 { 1 }
"#,
        )
        .expect_err("expected parse error for derive on fn");
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("only supported on struct and enum declarations")),
            "unexpected diags: {:?}",
            diags
        );
    }
}

