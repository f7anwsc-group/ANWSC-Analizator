//! Проверка обновлений по `release`-манифесту.
//!
//! Поддерживаются корневые секции `windows`, `linux`, `macos`, внутри —
//! `stable`/`stable_arm`/`beta`. Дополнительно поддерживаются поле `version`
//! в корне и история `history` для UI.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Единственная версия приложения; синхронизируется `scripts/bump-version.py`.
pub const APP_VERSION: &str = "1.0.0";

const MAX_RELEASE_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub available: bool,
    pub details: String,
    /// Пустая строка означает, что публичная ссылка на загрузку не настроена.
    pub link: String,
    pub platform: String,
    pub channel: String,
}

/// Загрузить и разобрать release-манифест.
pub fn check(current: &str, url: &str) -> Result<UpdateInfo, String> {
    let body = crate::vpn::import::fetch(url)?;
    parse_release(current, &body)
}

fn parse_release(current: &str, body: &str) -> Result<UpdateInfo, String> {
    if body.trim().is_empty() {
        return Err("release-манифест пуст".into());
    }
    if body.len() > MAX_RELEASE_BYTES {
        return Err(format!(
            "release-манифест слишком большой (более {MAX_RELEASE_BYTES} байт)"
        ));
    }

    let manifest: Value = serde_json::from_str(body)
        .map_err(|error| format!("некорректный release JSON: {error}"))?;
    if !manifest.is_object() {
        return Err("release-манифест должен быть JSON-объектом".into());
    }

    let platform = platform_key();
    let channel = "stable".to_string();
    let platform_section = manifest.get(&platform);

    let entry = platform_section
        .and_then(|section| section.get(&channel))
        .or_else(|| platform_section.and_then(|section| section.get("stable_arm")))
        .or_else(|| platform_section.and_then(|section| section.get("beta")))
        .unwrap_or(&manifest);

    let latest = string_field(entry, "version")
        .or_else(|| string_field(&manifest, "version"))
        .ok_or_else(|| format!("в release-манифесте нет версии для платформы {platform}"))?;

    // Подробные заметки из истории важнее короткого описания канала:
    // в bundled-манифесте канал содержит общую фразу, а история — список изменений.
    let details = history_details(&manifest, &latest)
        .or_else(|| string_field(entry, "details"))
        .unwrap_or_default();

    let link = string_field(entry, "link")
        .filter(|link| crate::vpn::import::validate_https_url(link).is_ok())
        .unwrap_or_default();

    let available = version_newer(&latest, current);

    Ok(UpdateInfo {
        current: current.trim().to_string(),
        latest,
        available,
        details,
        link,
        platform,
        channel,
    })
}

fn platform_key() -> String {
    match std::env::consts::OS {
        "windows" => "windows".to_string(),
        "macos" => "macos".to_string(),
        _ => "linux".to_string(),
    }
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn history_details(manifest: &Value, version: &str) -> Option<String> {
    let history = manifest.get("history")?.as_array()?;
    let wanted = normalize_version(version);
    history
        .iter()
        .find(|item| {
            string_field(item, "version")
                .map(|value| normalize_version(&value) == wanted)
                .unwrap_or(false)
        })
        .and_then(|item| string_field(item, "details"))
}

fn normalize_version(value: &str) -> String {
    value
        .trim()
        .trim_start_matches(|character| character == 'v' || character == 'V')
        .to_string()
}

/// Сравнение версий вида `1.0.0`, `v1.2` или `2.0.0-beta.1`.
fn version_newer(latest: &str, current: &str) -> bool {
    let (latest, latest_stable) = version_parts(latest);
    let (current, current_stable) = version_parts(current);
    for index in 0..latest.len().max(current.len()) {
        let left = latest.get(index).copied().unwrap_or(0);
        let right = current.get(index).copied().unwrap_or(0);
        if left != right {
            return left > right;
        }
    }
    // При равной числовой версии стабильный релиз новее prerelease.
    latest_stable && !current_stable
}

fn version_parts(value: &str) -> (Vec<u64>, bool) {
    let value = value
        .trim()
        .trim_start_matches(|character| character == 'v' || character == 'V');
    let (core, prerelease) = value.split_once('-').unwrap_or((value, ""));
    let parts = core
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u64>().ok())
        .collect();
    (parts, prerelease.is_empty())
}

