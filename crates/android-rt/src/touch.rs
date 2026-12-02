use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Features {
    menus: bool,
    shortcuts: bool,
    gestures: bool,
    back: bool,
}

impl Features {
    pub fn load(app: &Path) -> Self {
        std::fs::read(app.join("e2a-touch.json")).ok()
            .filter(|bytes| bytes.len() <= 1024)
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default()
    }

    pub fn menus_or_shortcuts(self) -> bool {
        self.menus || self.shortcuts
    }
}

pub fn accelerator(text: &str) -> Option<String> {
    if text.len() > 96 { return None; }
    let modifiers = ["Ctrl", "Alt", "Shift", "Meta"];
    let mut active = [false; 4];
    let mut key = None;
    for part in text.split('+').map(str::trim) {
        let part = part.to_ascii_lowercase();
        let modifier = match part.as_str() {
            "cmdorctrl" | "commandorcontrol" | "ctrl" | "control" => Some(0),
            "alt" | "option" => Some(1),
            "shift" => Some(2),
            "cmd" | "command" | "meta" | "super" => Some(3),
            _ => None,
        };
        if let Some(index) = modifier {
            if active[index] { return None; }
            active[index] = true;
            continue;
        }
        if key.is_some() { return None; }
        key = Some(match part.as_str() {
            "plus" => "Plus".into(),
            "space" => "Space".into(),
            "esc" | "escape" => "Escape".into(),
            "return" | "enter" => "Enter".into(),
            "tab" => "Tab".into(),
            "backspace" => "Backspace".into(),
            "delete" => "Delete".into(),
            "home" => "Home".into(),
            "end" => "End".into(),
            "pageup" => "PageUp".into(),
            "pagedown" => "PageDown".into(),
            "up" | "arrowup" => "ArrowUp".into(),
            "down" | "arrowdown" => "ArrowDown".into(),
            "left" | "arrowleft" => "ArrowLeft".into(),
            "right" | "arrowright" => "ArrowRight".into(),
            single if single.len() == 1 && single.as_bytes()[0].is_ascii_graphic() => {
                single.to_ascii_uppercase()
            }
            function if function.strip_prefix('f').and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| (1..=24).contains(&n)) => function.to_ascii_uppercase(),
            _ => return None,
        });
    }
    let mut parts: Vec<&str> = modifiers.into_iter().zip(active).filter_map(|(part, enabled)| enabled.then_some(part)).collect();
    let key = key?;
    parts.push(&key);
    Some(parts.join("+"))
}

#[cfg(test)]
mod tests {
    use super::accelerator;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn pbt_touch_accelerator_normalization(key in b'a'..=b'z', shift in any::<bool>()) {
            let key = char::from(key);
            let input = if shift { format!("shift + CmdOrCtrl + {key}") } else { format!("CommandOrControl+{key}") };
            let normalized = accelerator(&input).unwrap();
            prop_assert!(normalized.starts_with("Ctrl+"));
            prop_assert_eq!(accelerator(&normalized), Some(normalized));
            prop_assert_eq!(accelerator(&format!("Ctrl+CmdOrCtrl+{key}")), None);
        }
    }
}
