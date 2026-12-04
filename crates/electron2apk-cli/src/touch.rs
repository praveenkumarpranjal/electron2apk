use serde::Serialize;

pub const SCRIPT: &str = include_str!("touch_overlay.js");

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Features {
    pub menus: bool,
    pub shortcuts: bool,
    pub gestures: bool,
    pub back: bool,
}

impl Features {
    pub fn parse(enabled: bool, selection: Option<&str>) -> Result<Self, String> {
        if !enabled {
            return Ok(Self::default());
        }
        let mut features = Self::default();
        for name in selection.unwrap_or("menus,shortcuts,gestures,back").split(',') {
            match name.trim() {
                "menus" => features.menus = true,
                "shortcuts" => features.shortcuts = true,
                "gestures" => features.gestures = true,
                "back" => features.back = true,
                _ => return Err(format!("Unknown touch feature {name:?}")),
            }
        }
        Ok(features)
    }

    pub fn enabled(self) -> bool {
        self.menus || self.shortcuts || self.gestures || self.back
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use electron2apk_rt::session::{run_app_session, Workload, WorkloadStep};
    use proptest::prelude::*;
    use serde_json::json;
    use std::fs;

    /// Fake DOM + controllable clock that runs the real `touch_overlay.js` under Node.
    const DOM_HARNESS: &str = r#"
const fs = require('fs');
const [overlayPath, planPath] = process.argv.slice(2);
const plan = JSON.parse(fs.readFileSync(planPath, 'utf8'));
// Start at a realistic page age; performance.now() is never 0 when a user presses Back.
let now = 10000; const timers = []; let nextTimer = 1;
const setTimeout = (fn, ms) => { const id = nextTimer++; timers.push({ id, at: now + ms, fn }); return id; };
const clearTimeout = (id) => { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); };
const advance = (ms) => { now += ms; for (;;) { const due = timers.filter(t => t.at <= now).sort((a, b) => a.at - b.at)[0]; if (!due) break; clearTimeout(due.id); due.fn(); } };
const performance = { now: () => now };
class Event { constructor(type, init = {}) { Object.assign(this, init); this.type = type; this.defaultPrevented = false; this.isTrusted = false; } preventDefault() { if (this.cancelable) this.defaultPrevented = true; } stopImmediatePropagation() {} }
class MouseEvent extends Event {}
class KeyboardEvent extends Event {}
const log = [];
class El {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.dataset = {}; this.hidden = false; this.listeners = {}; this.isConnected = true; this.z = 0; }
  append(...c) { for (const x of c) { x.parent = this; this.children.push(x); } }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter(x => x !== this); }
  replaceChildren(...c) { this.children = []; this.append(...c); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  attachShadow() { return new El('shadow'); }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  dispatchEvent(ev) { log.push({ on: this.name || this.tagName, type: ev.type }); for (const fn of this.listeners[ev.type] || []) fn(ev); return !ev.defaultPrevented; }
  querySelectorAll(sel) { return sel === 'button[data-menu]' ? this.children.filter(c => c.dataset.menu) : []; }
  getClientRects() { return [1]; }
  closest(sel) { return this.native ? this : null; }
}
let modals = [];
const docListeners = {};
const document = {
  documentElement: new El('html'), activeElement: null,
  createElement: (t) => new El(t),
  addEventListener: (t, fn) => { (docListeners[t] ||= []).push(fn); },
  querySelectorAll: () => modals,
  dispatchEvent: () => true,
};
const fire = (t, ev) => { for (const fn of docListeners[t] || []) fn(ev); };
const getComputedStyle = (el) => ({ zIndex: String(el.z), visibility: 'visible' });
const history = { back: () => log.push({ action: 'historyBack' }) };
const posts = [];
const src = fs.readFileSync(overlayPath, 'utf8');
const install = new Function('document', 'setTimeout', 'clearTimeout', 'performance', 'Event', 'MouseEvent', 'KeyboardEvent', 'getComputedStyle', 'history', src + '\nreturn installE2aTouch;')(document, setTimeout, clearTimeout, performance, Event, MouseEvent, KeyboardEvent, getComputedStyle, history);
const overlay = install(plan.flags, (m) => posts.push(m));
const out = { posts, log };
if (plan.kind === 'back') {
  if (plan.doublePress) { overlay({ type: 'touchBack', canGoBack: false }); advance(1000); }
  if (plan.sheetOpen) overlay({ type: 'touchMenu', args: [[{ label: 'File', enabled: true, id: 'm1' }], [], true] });
  modals = plan.modalZ.map((z, i) => { const m = new El('dialog'); m.name = 'modal' + i; m.z = z; m.close = () => log.push({ action: 'modalClose', which: m.name }); return m; });
  log.length = 0; posts.length = 0;
  overlay({ type: 'touchBack', canGoBack: plan.canGoBack });
} else {
  const target = new El('div'); target.name = 'target'; target.native = plan.nativeTarget;
  fire('pointerdown', { isPrimary: plan.isPrimary, pointerType: plan.pointerType, target, pointerId: 1, clientX: 100, clientY: 100 });
  fire('pointermove', { pointerId: 1, clientX: 100 + plan.dx, clientY: 100 + plan.dy });
  advance(200);
  if (plan.liftEarly) fire('pointerup', {});
  advance(300);
}
process.stdout.write(JSON.stringify(out));
"#;

    fn run_overlay(plan: &serde_json::Value) -> Option<serde_json::Value> {
        if !std::process::Command::new("node").arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipping: Node.js not found");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let (src, pl, h) = (dir.path().join("overlay.js"), dir.path().join("plan.json"), dir.path().join("h.cjs"));
        fs::write(&src, SCRIPT).unwrap();
        fs::write(&pl, plan.to_string()).unwrap();
        fs::write(&h, DOM_HARNESS).unwrap();
        let out = std::process::Command::new("node").arg(&h).arg(&src).arg(&pl).output().unwrap();
        assert!(out.status.success(), "overlay harness failed: {}", String::from_utf8_lossy(&out.stderr));
        Some(serde_json::from_slice(&out.stdout).unwrap())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn pbt_touch_menu_selection_identity(
            item_count in 1usize..5,
            target_idx in 0usize..5,
        ) {
            let idx = target_idx % item_count;
            let dir = tempfile::tempdir().unwrap();
            let app = dir.path().join("app");
            fs::create_dir_all(&app).unwrap();
            fs::write(
                app.join("e2a-touch.json"),
                r#"{"menus":true,"shortcuts":true,"gestures":false,"back":false}"#,
            ).unwrap();
            let mut items_js = String::new();
            for i in 0..item_count {
                items_js.push_str(&format!(
                    "{{ label: 'Item {i}', enabled: true, accelerator: 'CmdOrCtrl+{ch}', click: () => {{ selected.push('item-{i}'); }} }},",
                    ch = char::from(b'A' + (i as u8))
                ));
            }
            fs::write(
                app.join("main.cjs"),
                format!(
                    r#"
const {{ Menu, ipcMain }} = require('electron');
const selected = [];
const menu = Menu.buildFromTemplate([
  {{ label: 'File', submenu: [{items_js}] }}
]);
Menu.setApplicationMenu(menu);
ipcMain.handle('test:selected', () => selected.slice());
"#
                ),
            ).unwrap();

            // After setApplicationMenu (menu 1) + __e2a:did-finish-load republish (menu 2),
            // submenu items under top-level index 0 have opaque IDs "item-2-0-{idx}".
            let target_id = format!("item-2-0-{idx}");
            let rep = run_app_session(
                &app,
                "main.cjs",
                &dir.path().join("work"),
                None,
                &Workload {
                    settle_ms: 10,
                    steps: vec![
                        WorkloadStep {
                            send: Some("__e2a:did-finish-load".into()),
                            ..Default::default()
                        },
                        WorkloadStep {
                            send: Some("__e2a:touch-select".into()),
                            args: vec![json!(target_id)],
                            ..Default::default()
                        },
                        WorkloadStep {
                            invoke: Some("test:selected".into()),
                            ..Default::default()
                        },
                    ],
                },
            ).unwrap();
            prop_assert!(rep.init_ok);
            let expected = json!([format!("item-{idx}")]);
            prop_assert_eq!(&rep.steps.last().unwrap().data, &expected);
        }

        /// touch-layer long-press, on the real overlay: fires exactly once (contextmenu + haptic)
        /// only for a primary touch pointer, off native-touch/interactive targets, that stays
        /// within 12 px and is held for 450 ms.
        #[test]
        fn pbt_touch_long_press_state(
            is_primary in any::<bool>(),
            is_touch in any::<bool>(),
            native_target in any::<bool>(),
            dx in 0.0f64..20.0,
            dy in 0.0f64..20.0,
            lift_early in any::<bool>(),
        ) {
            let plan = json!({
                "kind": "longPress", "flags": {"gestures": true},
                "isPrimary": is_primary, "pointerType": if is_touch { "touch" } else { "mouse" },
                "nativeTarget": native_target, "dx": dx, "dy": dy, "liftEarly": lift_early,
            });
            let Some(out) = run_overlay(&plan) else { return Ok(()); };
            let should_fire = is_primary && is_touch && !native_target && dx.hypot(dy) <= 12.0 && !lift_early;
            let menus = out["log"].as_array().unwrap().iter().filter(|e| e["type"] == "contextmenu" && e["on"] == "target").count();
            let haptics = out["posts"].as_array().unwrap().iter().filter(|p| p["type"] == "e2a.haptic").count();
            prop_assert_eq!(menus, usize::from(should_fire));
            prop_assert_eq!(haptics, usize::from(should_fire));
        }

        /// touch-layer Back priority, on the real overlay: open sheet, then the top-most modal
        /// (highest z-index, later wins ties), then WebView history, then double-press exit.
        #[test]
        fn pbt_touch_back_priority(
            sheet_open in any::<bool>(),
            modal_z in prop::collection::vec(0i32..4, 0..4),
            can_go_back in any::<bool>(),
            double_press in any::<bool>(),
        ) {
            let plan = json!({
                "kind": "back", "flags": {"menus": true, "back": true},
                "sheetOpen": sheet_open, "modalZ": modal_z, "canGoBack": can_go_back, "doublePress": double_press,
            });
            let Some(out) = run_overlay(&plan) else { return Ok(()); };
            let log = out["log"].as_array().unwrap();
            let posts = out["posts"].as_array().unwrap();
            let closed: Vec<&str> = log.iter().filter(|e| e["action"] == "modalClose").map(|e| e["which"].as_str().unwrap()).collect();
            let history_back = log.iter().any(|e| e["action"] == "historyBack");
            let exit = posts.iter().any(|p| p["type"] == "touchExit");
            if sheet_open {
                prop_assert!(closed.is_empty() && !history_back && !exit);
            } else if !modal_z.is_empty() {
                let top = (0..modal_z.len()).max_by_key(|&i| (modal_z[i], i)).unwrap();
                prop_assert_eq!(closed, vec![format!("modal{top}")]);
                prop_assert!(!history_back && !exit);
            } else if can_go_back {
                prop_assert!(history_back && !exit);
            } else {
                prop_assert_eq!(exit, double_press);
                prop_assert!(!history_back);
            }
        }

        #[test]
        fn pbt_touch_feature_isolation(
            menus in any::<bool>(),
            shortcuts in any::<bool>(),
            gestures in any::<bool>(),
            back in any::<bool>(),
        ) {
            let mut names = Vec::new();
            if menus { names.push("menus"); }
            if shortcuts { names.push("shortcuts"); }
            if gestures { names.push("gestures"); }
            if back { names.push("back"); }
            let enabled_flag = !names.is_empty();
            let sel = names.join(",");
            let parsed = Features::parse(enabled_flag, if enabled_flag { Some(sel.as_str()) } else { None }).unwrap();
            prop_assert_eq!(parsed.menus, menus);
            prop_assert_eq!(parsed.shortcuts, shortcuts);
            prop_assert_eq!(parsed.gestures, gestures);
            prop_assert_eq!(parsed.back, back);
            prop_assert_eq!(parsed.enabled(), enabled_flag);
            let off = Features::parse(false, Some("menus,shortcuts")).unwrap();
            prop_assert!(!off.enabled());
        }
    }
}
