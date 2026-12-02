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
