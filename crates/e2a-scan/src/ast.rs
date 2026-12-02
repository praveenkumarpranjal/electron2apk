use super::{
    valid_channel, Diagnostic, ExposedSurface, IpcOperation, IpcSite, Kind, Location, PayloadType,
    Scan,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{walk, Visit};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::scope::{ScopeFlags, ScopeId};
use std::cell::Cell;
use std::collections::HashMap;
use std::path::Path;

type LocalScript = (String, bool, Location);

#[derive(Clone)]
enum Binding {
    Module { name: String, members: Vec<String> },
    String(String),
}

impl Binding {
    fn module(name: &str) -> Self {
        Self::Module {
            name: name.into(),
            members: Vec::new(),
        }
    }

    fn member(self, property: &str) -> Option<Self> {
        match self {
            Self::Module { name, mut members } => {
                members.push(property.into());
                Some(Self::Module { name, members })
            }
            Self::String(_) => None,
        }
    }
}

struct Inventory<'scan> {
    scan: &'scan mut Scan,
    file: &'scan str,
    links: Vec<LocalScript>,
    scopes: Vec<HashMap<String, Option<Binding>>>,
}

impl Inventory<'_> {
    fn location(&self, offset: u32) -> Location {
        Location {
            file: self.file.into(),
            byte_offset: offset,
        }
    }

    fn diagnostic(&mut self, offset: u32, message: &'static str) {
        self.scan.diagnostics.insert(Diagnostic {
            location: self.location(offset),
            message,
        });
    }

    fn usage(&mut self, kind: Kind, name: &str, offset: u32) {
        let location = self.location(offset);
        self.scan
            .usages
            .entry((kind, name.into()))
            .or_default()
            .insert(location);
    }

    fn dependency(&mut self, name: &str, offset: u32) {
        if name.starts_with("./") || name.starts_with("../") || name.starts_with('/') {
            self.links.push((name.into(), false, self.location(offset)));
        } else if name != "electron" {
            let node = name.strip_prefix("node:").unwrap_or(name);
            let is_builtin = name.starts_with("node:")
                || matches!(
                    node,
                    "fs" | "fs/promises"
                        | "path"
                        | "os"
                        | "child_process"
                        | "net"
                        | "zlib"
                        | "crypto"
                        | "events"
                        | "url"
                        | "util"
                        | "buffer"
                        | "http"
                        | "https"
                        | "tls"
                        | "worker_threads"
                        | "vm"
                        | "stream"
                        | "assert"
                        | "module"
                        | "process"
                );
            if is_builtin {
                let canonical = if node == "sqlite" {
                    "node:sqlite"
                } else {
                    node
                };
                self.usage(Kind::NodeBuiltin, canonical, offset);
            } else {
                self.usage(Kind::Dependency, name, offset);
            }
        }
    }

    fn bind(&mut self, name: &str, binding: Option<Binding>) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.into(), binding);
        }
    }

    fn lookup(&self, name: &str) -> Option<&Option<Binding>> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    fn bind_pattern(&mut self, pattern: &BindingPattern<'_>, value: Option<Binding>, offset: u32) {
        match &pattern.kind {
            BindingPatternKind::BindingIdentifier(id) => self.bind(id.name.as_str(), value),
            BindingPatternKind::ObjectPattern(object) => {
                for property in &object.properties {
                    let member = property
                        .key
                        .static_name()
                        .and_then(|key| value.clone().and_then(|value| value.member(key.as_ref())));
                    self.record_electron_binding(member.as_ref(), offset);
                    self.bind_pattern(&property.value, member, offset);
                }
            }
            _ => {}
        }
    }

    fn binding(&self, expression: &Expression<'_>, depth: u8) -> Option<Binding> {
        if depth == 0 {
            return None;
        }
        let expression = expression.without_parentheses();
        if let Some(member) = expression.as_member_expression() {
            let property = member.static_property_name()?;
            return self.binding(member.object(), depth - 1)?.member(property);
        }
        match expression {
            Expression::Identifier(id) => self.lookup(id.name.as_str())?.clone(),
            Expression::StringLiteral(literal) => Some(Binding::String(literal.value.to_string())),
            Expression::TemplateLiteral(template) if template.expressions.is_empty() => Some(
                Binding::String(template.quasis.first()?.value.cooked?.to_string()),
            ),
            Expression::CallExpression(call) if self.is_require(&call.callee) => {
                match self.binding(call.arguments.first()?.as_expression()?, depth - 1)? {
                    Binding::String(name) => Some(Binding::module(&name)),
                    Binding::Module { .. } => None,
                }
            }
            _ => None,
        }
    }

    fn constant_string(&self, expression: &Expression<'_>) -> Option<String> {
        match self.binding(expression, 12)? {
            Binding::String(value) => Some(value),
            Binding::Module { .. } => None,
        }
    }

    fn is_require(&self, callee: &Expression<'_>) -> bool {
        matches!(callee.without_parentheses(), Expression::Identifier(id)
            if id.name == "require" && self.lookup("require").is_none())
    }

    fn record_electron_binding(&mut self, binding: Option<&Binding>, offset: u32) {
        if let Some(Binding::Module { name, members }) = binding {
            if name == "electron" && !members.is_empty() {
                self.usage(Kind::Electron, &members.join("."), offset);
            }
        }
    }

    fn preload_path(&self, expression: &Expression<'_>, depth: u8) -> Option<String> {
        if depth == 0 {
            return None;
        }
        if let Some(value) = self.constant_string(expression) {
            return Some(value);
        }
        let expression = expression.without_parentheses();
        if let Some(member) = expression.as_member_expression() {
            if matches!(member.object(), Expression::MetaProperty(meta)
                if meta.meta.name == "import" && meta.property.name == "meta")
            {
                return match member.static_property_name()? {
                    "dirname" => Some(".".into()),
                    "filename" | "url" => Some(self.file.rsplit('/').next()?.into()),
                    _ => None,
                };
            }
        }
        match expression {
            Expression::Identifier(id)
                if id.name == "__dirname" && self.lookup("__dirname").is_none() =>
            {
                Some(".".into())
            }
            Expression::Identifier(id)
                if id.name == "__filename" && self.lookup("__filename").is_none() =>
            {
                Some(self.file.rsplit('/').next()?.into())
            }
            Expression::CallExpression(call) => {
                let Binding::Module { name, members } = self.binding(&call.callee, 12)? else {
                    return None;
                };
                let module = name.strip_prefix("node:").unwrap_or(&name);
                let method = members.first().map(String::as_str)?;
                if members.len() != 1 {
                    return None;
                }
                let argument = call.arguments.first()?.as_expression()?;
                match (module, method) {
                    ("path", "join" | "resolve") => {
                        let mut path = std::path::PathBuf::new();
                        for part in &call.arguments {
                            path.push(self.preload_path(part.as_expression()?, depth - 1)?);
                        }
                        path.to_str().map(str::to_owned)
                    }
                    ("path", "dirname") => {
                        let file = self.preload_path(argument, depth - 1)?;
                        let parent = Path::new(&file).parent()?.to_str()?;
                        Some(if parent.is_empty() { "." } else { parent }.into())
                    }
                    ("url", "fileURLToPath") => self.preload_path(argument, depth - 1),
                    _ => None,
                }
            }
            Expression::NewExpression(call) if matches!(&call.callee, Expression::Identifier(id) if id.name == "URL") =>
            {
                let base = call
                    .arguments
                    .get(1)?
                    .as_expression()?
                    .as_member_expression()?;
                if !matches!(base.object(), Expression::MetaProperty(meta)
                    if meta.meta.name == "import" && meta.property.name == "meta")
                    || base.static_property_name() != Some("url")
                {
                    return None;
                }
                self.constant_string(call.arguments.first()?.as_expression()?)
            }
            _ => None,
        }
    }

    fn record_ipc(&mut self, operation: IpcOperation, call: &CallExpression<'_>) {
        use IpcOperation::*;
        let offset = call.span.start;
        let channel = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(|expr| self.constant_string(expr));
        match channel.as_deref() {
            None => self.diagnostic(
                offset,
                "Dynamic IPC channel; supply a reviewed exact name if needed",
            ),
            Some(name) if !valid_channel(name) => {
                self.diagnostic(
                    offset,
                    "Reserved or invalid app IPC channel is excluded from the policy",
                );
            }
            Some(_) => {}
        }
        let direction = match operation {
            Handle | Listen | Invoke | Send => "rendererToMain",
            Emit | Receive => "mainToRenderer",
        };
        let argument_types = call
            .arguments
            .iter()
            .skip(1)
            .map(|arg| {
                arg.as_expression()
                    .map_or(PayloadType::Unknown, |expr| shape(expr, 4))
            })
            .collect();
        self.scan.sites.insert(IpcSite {
            location: self.location(offset),
            operation,
            direction,
            channel,
            argument_types,
        });
    }

    fn record_surface(&mut self, call: &CallExpression<'_>) {
        let name = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .and_then(|expr| self.constant_string(expr));
        let shape = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .map_or(PayloadType::Unknown, |expr| shape(expr, 4));
        self.scan.surfaces.insert(ExposedSurface {
            location: self.location(call.span.start),
            namespace: name,
            shape,
        });
    }
}

impl<'a> Visit<'a> for Inventory<'_> {
    fn enter_scope(&mut self, _: ScopeFlags, _: &Cell<Option<ScopeId>>) {
        self.scopes.push(HashMap::new());
    }

    fn leave_scope(&mut self) {
        self.scopes.pop();
    }

    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        self.bind(id.name.as_str(), None);
    }

    fn visit_import_declaration(&mut self, import: &ImportDeclaration<'a>) {
        let module = import.source.value.as_str();
        self.dependency(module, import.span.start);
        if let Some(specifiers) = &import.specifiers {
            for specifier in specifiers {
                let binding = Binding::module(module);
                match specifier {
                    ImportDeclarationSpecifier::ImportSpecifier(named) => {
                        let binding = binding.member(named.imported.name().as_str());
                        self.record_electron_binding(binding.as_ref(), named.span.start);
                        self.bind(named.local.name.as_str(), binding);
                    }
                    ImportDeclarationSpecifier::ImportDefaultSpecifier(default) => {
                        self.bind(default.local.name.as_str(), Some(binding));
                    }
                    ImportDeclarationSpecifier::ImportNamespaceSpecifier(namespace) => {
                        self.bind(namespace.local.name.as_str(), Some(binding));
                    }
                }
            }
        }
    }

    fn visit_export_named_declaration(&mut self, export: &ExportNamedDeclaration<'a>) {
        if let Some(source) = &export.source {
            self.dependency(source.value.as_str(), source.span.start);
        }
        walk::walk_export_named_declaration(self, export);
    }

    fn visit_export_all_declaration(&mut self, export: &ExportAllDeclaration<'a>) {
        self.dependency(export.source.value.as_str(), export.source.span.start);
        walk::walk_export_all_declaration(self, export);
    }

    fn visit_import_expression(&mut self, import: &ImportExpression<'a>) {
        if let Some(name) = self.constant_string(&import.source) {
            self.dependency(&name, import.span.start);
        } else {
            self.diagnostic(import.span.start, "Dynamic import could not be followed");
        }
        walk::walk_import_expression(self, import);
    }

    fn visit_variable_declarator(&mut self, variable: &VariableDeclarator<'a>) {
        let binding = variable
            .init
            .as_ref()
            .and_then(|init| self.binding(init, 12));
        walk::walk_variable_declarator(self, variable);
        self.bind_pattern(&variable.id, binding, variable.span.start);
    }

    fn visit_member_expression(&mut self, member: &MemberExpression<'a>) {
        let root = self.binding(member.object(), 12);
        let binding = root.and_then(|root| root.member(member.static_property_name()?));
        self.record_electron_binding(binding.as_ref(), member.span().start);
        walk::walk_member_expression(self, member);
    }

    fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
        if property.key.static_name().as_deref() == Some("webPreferences") {
            if let Expression::ObjectExpression(options) = property.value.without_parentheses() {
                for option in &options.properties {
                    if let ObjectPropertyKind::ObjectProperty(option) = option {
                        if option.key.static_name().as_deref() == Some("preload") {
                            if let Some(path) = self.preload_path(&option.value, 12) {
                                self.links
                                    .push((path, true, self.location(option.span.start)));
                            } else {
                                self.diagnostic(
                                    option.span.start,
                                    "Dynamic webPreferences.preload",
                                );
                            }
                        }
                    }
                }
            } else {
                self.diagnostic(
                    property.span.start,
                    "Dynamic webPreferences may supply a preload",
                );
            }
        }
        walk::walk_object_property(self, property);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.is_require(&call.callee) {
            if let Some(name) = call
                .arguments
                .first()
                .and_then(Argument::as_expression)
                .and_then(|expr| self.constant_string(expr))
            {
                self.dependency(&name, call.span.start);
            } else {
                self.diagnostic(call.span.start, "Dynamic require could not be followed");
            }
        }
        if let Some(Binding::Module { name, members }) = self.binding(&call.callee, 12) {
            if name == "electron" && members.len() == 2 {
                let operation = match (members[0].as_str(), members[1].as_str()) {
                    ("ipcMain", "handle" | "handleOnce") => Some(IpcOperation::Handle),
                    ("ipcMain", "on" | "once") => Some(IpcOperation::Listen),
                    ("ipcRenderer", "invoke") => Some(IpcOperation::Invoke),
                    ("ipcRenderer", "send") => Some(IpcOperation::Send),
                    ("ipcRenderer", "on" | "once") => Some(IpcOperation::Receive),
                    ("contextBridge", "exposeInMainWorld") => {
                        self.record_surface(call);
                        None
                    }
                    _ => None,
                };
                if let Some(operation) = operation {
                    self.record_ipc(operation, call);
                }
            }
        } else if let Some(member) = call.callee.as_member_expression() {
            if member.static_property_name() == Some("send")
                && member
                    .object()
                    .as_member_expression()
                    .and_then(MemberExpression::static_property_name)
                    .is_some_and(|property| property == "webContents" || property == "sender")
            {
                self.record_ipc(IpcOperation::Emit, call);
            }
        }
        walk::walk_call_expression(self, call);
    }
}

fn shape(expression: &Expression<'_>, depth: u8) -> PayloadType {
    if depth == 0 {
        return PayloadType::Unknown;
    }
    match expression.without_parentheses() {
        Expression::NullLiteral(_) => PayloadType::Null,
        Expression::BooleanLiteral(_) => PayloadType::Boolean,
        Expression::NumericLiteral(_) => PayloadType::Number,
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => PayloadType::String,
        Expression::ArrayExpression(_) => PayloadType::Array,
        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => {
            PayloadType::Function
        }
        Expression::ObjectExpression(object) => {
            let mut fields = std::collections::BTreeMap::new();
            for property in &object.properties {
                let ObjectPropertyKind::ObjectProperty(property) = property else {
                    return PayloadType::Unknown;
                };
                let Some(name) = property.key.static_name() else {
                    return PayloadType::Unknown;
                };
                fields.insert(name.into_owned(), shape(&property.value, depth - 1));
            }
            PayloadType::Object(fields)
        }
        _ => PayloadType::Unknown,
    }
}

pub(super) fn scan_source(bytes: &[u8], file: &str, scan: &mut Scan) -> Vec<LocalScript> {
    let mut visitor = Inventory {
        scan,
        file,
        links: Vec::new(),
        scopes: Vec::new(),
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        visitor.diagnostic(0, "Source is not valid UTF-8");
        return visitor.links;
    };
    let allocator = Allocator::default();
    let mut source_type = SourceType::from_path(file).unwrap_or_default();
    if Path::new(file).extension().is_some_and(|ext| ext == "js") {
        source_type = source_type.with_unambiguous(true);
    }
    let parsed = Parser::new(&allocator, text, source_type)
        .with_options(ParseOptions {
            allow_return_outside_function: true,
            ..ParseOptions::default()
        })
        .parse();
    if parsed.errors.is_empty() && !parsed.panicked {
        visitor.visit_program(&parsed.program);
    } else {
        visitor.diagnostic(0, "Source could not be parsed");
    }
    visitor.links
}
