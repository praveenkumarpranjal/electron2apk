use boa_engine::module::{Module, ModuleLoader, Referrer, SyntheticModuleInitializer};
use boa_engine::object::JsObject;
use boa_engine::property::{PropertyDescriptor, PropertyKey};
use boa_engine::{js_string, Context, JsNativeError, JsResult, JsString, JsValue, Source};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};

const BUILTIN_SPECIFIERS: &[&str] = &[
    "electron",
    "fs",
    "node:fs",
    "fs/promises",
    "node:fs/promises",
    "path",
    "node:path",
    "os",
    "node:os",
    "crypto",
    "node:crypto",
    "events",
    "node:events",
    "url",
    "node:url",
    "util",
    "node:util",
    "zlib",
    "node:zlib",
    "buffer",
    "node:buffer",
    "child_process",
    "node:child_process",
    "node-pty",
    "better-sqlite3",
    "sqlite",
    "node:sqlite",
    "keytar",
    "electron-store",
    "electron-log",
    "electron-updater",
    "electron-context-menu",
    "crc",
    "@cantoo/pdf-lib",
];

pub struct E2AModuleLoader {
    app_root: PathBuf,
    cache: RefCell<HashMap<String, Module>>,
}

impl E2AModuleLoader {
    pub fn new(app_root: PathBuf) -> Self {
        Self {
            app_root,
            cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn cache_module(&self, key: String, module: Module) {
        self.cache.borrow_mut().insert(key, module);
    }

    fn normalize_resolved(&self, base_dir: &Path, spec: &str) -> Result<PathBuf, String> {
        let raw = Path::new(spec);
        let joined = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            base_dir.join(raw)
        };
        let mut clean = PathBuf::new();
        for comp in joined.components() {
            match comp {
                Component::RootDir => clean.push("/"),
                Component::Normal(p) => clean.push(p),
                Component::CurDir => {}
                Component::ParentDir => {
                    clean.pop();
                }
                Component::Prefix(_) => {}
            }
        }
        if !clean.starts_with(&self.app_root) {
            return Err(format!(
                "Module resolution outside app sandbox: {}",
                clean.display()
            ));
        }
        Ok(clean)
    }

    fn resolve_file_candidate(&self, referrer_dir: &Path, spec: &str) -> Result<PathBuf, String> {
        let is_rel = spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/');
        let base_target = if is_rel {
            self.normalize_resolved(referrer_dir, spec)?
        } else {
            self.normalize_resolved(&self.app_root.join("node_modules"), spec)?
        };

        let candidates = [
            base_target.clone(),
            PathBuf::from(format!("{}.js", base_target.display())),
            PathBuf::from(format!("{}.mjs", base_target.display())),
            PathBuf::from(format!("{}.cjs", base_target.display())),
            PathBuf::from(format!("{}.json", base_target.display())),
            base_target.join("index.js"),
            base_target.join("index.mjs"),
        ];

        for c in candidates {
            if c.is_file() {
                return Ok(c);
            }
        }

        Err(format!(
            "Cannot find module '{}' from {}",
            spec,
            referrer_dir.display()
        ))
    }

    fn has_adapter(spec: &str, ctx: &mut Context) -> JsResult<bool> {
        let probe = ctx.global_object().get(js_string!("__e2aHasAdapter"), ctx)?;
        match probe.as_callable() {
            Some(f) => Ok(f
                .call(&JsValue::undefined(), &[js_string!(spec).into()], ctx)?
                .to_boolean()),
            None => Ok(false),
        }
    }

    fn wrap_value_as_synthetic(
        &self,
        val: JsValue,
        path: Option<PathBuf>,
        ctx: &mut Context,
    ) -> JsResult<Module> {
        let mut export_names = vec![js_string!("default")];
        if let Some(obj) = val.as_object() {
            for key in obj.own_property_keys(ctx)? {
                if let PropertyKey::String(s) = key {
                    let s_std = s.to_std_string_escaped();
                    if s_std != "default" && s_std != "__esModule" {
                        export_names.push(s);
                    }
                }
            }
        }

        let module = Module::synthetic(
            &export_names,
            SyntheticModuleInitializer::from_copy_closure_with_captures(
                move |m, captured, cx| {
                    m.set_export(&js_string!("default"), captured.clone())?;
                    if let Some(obj) = captured.as_object() {
                        for key in obj.own_property_keys(cx)? {
                            if let PropertyKey::String(s) = key {
                                let s_std = s.to_std_string_escaped();
                                if s_std != "default" && s_std != "__esModule" {
                                    let prop_val = obj.get(s.clone(), cx)?;
                                    m.set_export(&s, prop_val)?;
                                }
                            }
                        }
                    }
                    Ok(())
                },
                val,
            ),
            path,
            None,
            ctx,
        );
        Ok(module)
    }

    fn load_internal(&self, referrer: &Referrer, spec_str: &str, ctx: &mut Context) -> JsResult<Module> {
        if BUILTIN_SPECIFIERS.contains(&spec_str) || spec_str.starts_with("@lydell/node-pty") {
            let cache_key = format!("builtin:{spec_str}");
            if let Some(cached) = self.cache.borrow().get(&cache_key).cloned() {
                return Ok(cached);
            }
            let req_val = ctx.global_object().get(js_string!("require"), ctx)?;
            let req_fn = req_val
                .as_callable()
                .ok_or_else(|| JsNativeError::error().with_message("globalThis.require missing"))?;
            let val = req_fn.call(&JsValue::undefined(), &[js_string!(spec_str).into()], ctx)?;
            let module = self.wrap_value_as_synthetic(val, None, ctx)?;
            self.cache.borrow_mut().insert(cache_key, module.clone());
            return Ok(module);
        }

        let is_rel =
            spec_str.starts_with("./") || spec_str.starts_with("../") || spec_str.starts_with('/');

        // Approved compatibility adapters override node_modules resolution for their exact
        // specifier (the CJS require path performs the actual load and bookkeeping).
        if !is_rel && Self::has_adapter(spec_str, ctx)? {
            let cache_key = format!("adapter:{spec_str}");
            if let Some(cached) = self.cache.borrow().get(&cache_key).cloned() {
                return Ok(cached);
            }
            let req_val = ctx.global_object().get(js_string!("require"), ctx)?;
            let req_fn = req_val
                .as_callable()
                .ok_or_else(|| JsNativeError::error().with_message("globalThis.require missing"))?;
            let val = req_fn.call(&JsValue::undefined(), &[js_string!(spec_str).into()], ctx)?;
            let module = self.wrap_value_as_synthetic(val, None, ctx)?;
            self.cache.borrow_mut().insert(cache_key, module.clone());
            return Ok(module);
        }

        let ref_dir = referrer
            .path()
            .and_then(|p| p.parent())
            .unwrap_or(&self.app_root);

        let resolved = match self.resolve_file_candidate(ref_dir, spec_str) {
            Ok(p) => p,
            Err(err_msg) => {
                if !is_rel {
                    // Fallback to builtin require() stub for missing optional external npm deps
                    let cache_key = format!("extstub:{spec_str}");
                    if let Some(cached) = self.cache.borrow().get(&cache_key).cloned() {
                        return Ok(cached);
                    }
                    let req_val = ctx.global_object().get(js_string!("require"), ctx)?;
                    let req_fn = req_val.as_callable().ok_or_else(|| {
                        JsNativeError::error().with_message("globalThis.require missing")
                    })?;
                    let val =
                        req_fn.call(&JsValue::undefined(), &[js_string!(spec_str).into()], ctx)?;
                    let module = self.wrap_value_as_synthetic(val, None, ctx)?;
                    self.cache.borrow_mut().insert(cache_key, module.clone());
                    return Ok(module);
                }
                return Err(JsNativeError::error().with_message(err_msg).into());
            }
        };

        let cache_key = format!("file:{}", resolved.display());
        if let Some(cached) = self.cache.borrow().get(&cache_key).cloned() {
            return Ok(cached);
        }

        let ext = resolved
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "json" {
            let text = fs::read_to_string(&resolved)
                .map_err(|e| JsNativeError::error().with_message(e.to_string()))?;
            let module = Module::parse_json(js_string!(text), ctx)?;
            self.cache.borrow_mut().insert(cache_key, module.clone());
            return Ok(module);
        }

        let bytes = fs::read(&resolved)
            .map_err(|e| JsNativeError::error().with_message(e.to_string()))?;

        if ext != "cjs" {
            let source = Source::from_reader(Cursor::new(bytes.clone()), Some(&resolved));
            if let Ok(module) = Module::parse(source, None, ctx) {
                self.cache.borrow_mut().insert(cache_key, module.clone());
                return Ok(module);
            }
        }

        // CommonJS fallback (.cjs or non-ESM module)
        let loader_val = ctx.global_object().get(js_string!("__e2aLoadCjsFile"), ctx)?;
        let loader_fn = loader_val
            .as_callable()
            .ok_or_else(|| JsNativeError::error().with_message("__e2aLoadCjsFile missing"))?;
        let path_str = resolved.to_string_lossy().into_owned();
        let val = loader_fn.call(&JsValue::undefined(), &[js_string!(path_str).into()], ctx)?;
        let module = self.wrap_value_as_synthetic(val, Some(resolved), ctx)?;
        self.cache.borrow_mut().insert(cache_key, module.clone());
        Ok(module)
    }
}

impl ModuleLoader for E2AModuleLoader {
    fn load_imported_module(
        &self,
        referrer: Referrer,
        specifier: JsString,
        finish_load: Box<dyn FnOnce(JsResult<Module>, &mut Context)>,
        context: &mut Context,
    ) {
        let spec_str = specifier.to_std_string_escaped();
        let result = self.load_internal(&referrer, &spec_str, context);
        finish_load(result, context);
    }

    fn register_module(&self, specifier: JsString, module: Module) {
        self.cache
            .borrow_mut()
            .insert(specifier.to_std_string_escaped(), module);
    }

    fn get_module(&self, specifier: JsString) -> Option<Module> {
        self.cache
            .borrow()
            .get(&specifier.to_std_string_escaped())
            .cloned()
    }

    fn init_import_meta(&self, import_meta: &JsObject, module: &Module, context: &mut Context) {
        if let Some(p) = module.path() {
            let file_url = format!("file://{}", p.display());
            let dir_str = p
                .parent()
                .map(|d| d.to_string_lossy().into_owned())
                .unwrap_or_default();
            let file_str = p.to_string_lossy().into_owned();
            let _ = import_meta.define_property_or_throw(
                js_string!("url"),
                PropertyDescriptor::builder()
                    .value(js_string!(file_url))
                    .writable(true)
                    .enumerable(true)
                    .configurable(true)
                    .build(),
                context,
            );
            let _ = import_meta.define_property_or_throw(
                js_string!("dirname"),
                PropertyDescriptor::builder()
                    .value(js_string!(dir_str))
                    .writable(true)
                    .enumerable(true)
                    .configurable(true)
                    .build(),
                context,
            );
            let _ = import_meta.define_property_or_throw(
                js_string!("filename"),
                PropertyDescriptor::builder()
                    .value(js_string!(file_str))
                    .writable(true)
                    .enumerable(true)
                    .configurable(true)
                    .build(),
                context,
            );
        }
    }
}
