//! Безопасное применение xray-конфига (config-apply, design D7).
//!
//! Конвейер: рендер → запись во временный файл рядом с целевым → `xray run -test`
//! → атомарная замена (rename) → рестарт сервиса. При любом сбое до замены
//! целевой конфиг остаётся нетронутым, сервис не рестартует. Повторное
//! применение идентичного состояния не вызывает рестарт.
//!
//! Валидатор и рестартер вынесены за трейты: боевые реализации запускают
//! `xray run -test` и `systemctl restart`, тесты подставляют mock-объекты.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::render::{render, Lists, RenderError};
use crate::state::State;

/// Результат применения конфига.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Конфиг заменён, сервис рестартован.
    Applied,
    /// Целевой конфиг уже совпадает с рендером; замена и рестарт не выполнялись.
    Unchanged,
}

/// Ошибки применения конфига.
#[derive(Debug, Error)]
pub enum ApplyError {
    #[error("рендер конфига: {0}")]
    Render(#[from] RenderError),
    #[error("чтение целевого конфига `{path}`: {source}")]
    ReadTarget { path: PathBuf, source: io::Error },
    #[error("запись временного конфига `{path}`: {source}")]
    WriteTemp { path: PathBuf, source: io::Error },
    #[error("конфиг не прошёл валидацию: {0}")]
    Validation(String),
    #[error("атомарная замена конфига `{path}`: {source}")]
    Replace { path: PathBuf, source: io::Error },
    #[error("подготовка каталога access-лога `{path}`: {source}")]
    AccessLogDir { path: PathBuf, source: io::Error },
    #[error("рестарт сервиса: {0}")]
    Restart(String),
}

/// Порт валидации отрендеренного конфига до замены.
pub trait ConfigValidator {
    /// Проверяет временный конфиг; `Err` — причина отказа.
    fn validate(&self, config_path: &Path) -> Result<(), String>;
}

/// Порт рестарта сервиса после успешной замены.
pub trait ServiceRestarter {
    /// Перезапускает сервис; `Err` — причина отказа.
    fn restart(&self) -> Result<(), String>;
}

/// Применяет рендер состояния к целевому конфигу по атомарному конвейеру.
///
/// При ошибке рендера, валидации или замены целевой конфиг не меняется и сервис
/// не рестартует. Если целевой конфиг уже совпадает с рендером, возвращается
/// [`ApplyOutcome::Unchanged`] без валидации и рестарта (идемпотентность).
pub fn apply<V: ConfigValidator + ?Sized, R: ServiceRestarter + ?Sized>(
    state: &State,
    lists: &Lists,
    target: &Path,
    validator: &V,
    restarter: &R,
) -> Result<ApplyOutcome, ApplyError> {
    // Рендер валидирует состояние; при ошибке файловая система не затрагивается.
    let rendered = render(state, lists)?;

    // Xray открывает access-лог при старте и падает, если каталога нет
    // (проверено на pinned v26.11.9), поэтому каталог создаётся до валидации
    // и рестарта. Права 0700: в логе — адреса клиентов и назначения.
    ensure_access_log_dir(state)?;

    // Идемпотентность: тот же рендер уже на месте — рестарт не нужен.
    if read_target(target)? == Some(rendered.clone().into_bytes()) {
        return Ok(ApplyOutcome::Unchanged);
    }

    // Временный файл в той же директории: rename в пределах одной ФС атомарен.
    let temp = temp_path(target);
    fs::write(&temp, rendered.as_bytes()).map_err(|source| ApplyError::WriteTemp {
        path: temp.clone(),
        source,
    })?;

    if let Err(reason) = validator.validate(&temp) {
        remove_temp(&temp);
        return Err(ApplyError::Validation(reason));
    }

    // Атомарная замена: целевой конфиг либо старый, либо новый целиком.
    if let Err(source) = fs::rename(&temp, target) {
        remove_temp(&temp);
        return Err(ApplyError::Replace {
            path: target.to_path_buf(),
            source,
        });
    }

    restarter.restart().map_err(ApplyError::Restart)?;
    Ok(ApplyOutcome::Applied)
}

/// Создаёт каталог access-лога (0700), если лог включён в состоянии.
fn ensure_access_log_dir(state: &State) -> Result<(), ApplyError> {
    if !state.panel.access_log.enabled {
        return Ok(());
    }
    let path = state.panel.access_log.path.clone();
    let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|source| ApplyError::AccessLogDir {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn read_target(path: &Path) -> Result<Option<Vec<u8>>, ApplyError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(ApplyError::ReadTarget {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Имя временного файла рядом с целевым: скрытое, с pid процесса. Рядом —
/// чтобы `rename` не пересекал границу файловых систем. Расширение целевого
/// файла сохраняется: Xray определяет формат конфига по нему и отвергает
/// временный файл без `.json`. Используется и атомарной записью состояния.
pub(crate) fn temp_path(target: &Path) -> PathBuf {
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("xray.json");
    let (stem, extension) = match file_name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => {
            (stem, Some(extension))
        }
        _ => (file_name, None),
    };
    let temp_name = match extension {
        Some(extension) => format!(".{stem}.tmp.{}.{extension}", std::process::id()),
        None => format!(".{stem}.tmp.{}", std::process::id()),
    };
    match target.parent() {
        Some(dir) => dir.join(temp_name),
        None => PathBuf::from(temp_name),
    }
}

fn remove_temp(path: &Path) {
    // Временный файл мог не создаться — ошибку очистки игнорируем, чтобы не
    // подменять исходную причину сбоя.
    let _ = fs::remove_file(path);
}

/// Ссылка на валидатор реализует сам порт — так можно передавать
/// `&dyn ConfigValidator` в конвейер применения.
impl<T: ConfigValidator + ?Sized> ConfigValidator for &T {
    fn validate(&self, config_path: &Path) -> Result<(), String> {
        (**self).validate(config_path)
    }
}

/// Ссылка на рестартер реализует сам порт — см. [`ConfigValidator`].
impl<T: ServiceRestarter + ?Sized> ServiceRestarter for &T {
    fn restart(&self) -> Result<(), String> {
        (**self).restart()
    }
}

/// Валидатор через `xray run -test -c <config>` (Xray pinned v26.11.9).
pub struct XrayTestValidator {
    pub binary: PathBuf,
}

impl ConfigValidator for XrayTestValidator {
    fn validate(&self, config_path: &Path) -> Result<(), String> {
        let output = std::process::Command::new(&self.binary)
            .arg("run")
            .arg("-test")
            .arg("-c")
            .arg(config_path)
            .output()
            .map_err(|error| format!("запуск `{}`: {error}", self.binary.display()))?;
        if output.status.success() {
            Ok(())
        } else {
            // Xray печатает причину отказа в stdout ("Failed to start: ..."),
            // поэтому в сообщение включаем оба потока, иначе диагностика пуста.
            let mut detail = Vec::new();
            for stream in [&output.stdout, &output.stderr] {
                let text = String::from_utf8_lossy(stream);
                let text = text.trim();
                if !text.is_empty() {
                    detail.push(text.to_string());
                }
            }
            Err(format!(
                "xray run -test завершился с ошибкой: {}",
                detail.join("\n")
            ))
        }
    }
}

/// Рестарт systemd-юнита через `systemctl restart <unit>`.
pub struct SystemctlRestarter {
    pub unit: String,
}

impl ServiceRestarter for SystemctlRestarter {
    fn restart(&self) -> Result<(), String> {
        let status = std::process::Command::new("systemctl")
            .arg("restart")
            .arg(&self.unit)
            .status()
            .map_err(|error| format!("запуск `systemctl restart {}`: {error}", self.unit))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "`systemctl restart {}` завершился с кодом {status}",
                self.unit
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::temp_path;
    use std::path::Path;

    #[test]
    fn temp_path_preserves_config_extension() {
        let temp = temp_path(Path::new("/etc/vpn-chain/xray.json"));
        let name = temp.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(".xray.tmp."));
        assert!(name.ends_with(".json"), "имя без .json: {name}");
        assert_eq!(temp.parent(), Some(Path::new("/etc/vpn-chain")));
    }

    #[test]
    fn temp_path_without_extension_keeps_stem() {
        let temp = temp_path(Path::new("xray"));
        let name = temp.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(".xray.tmp."));
        assert!(!name.contains(".json"));
    }
}
