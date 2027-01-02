//! Writes every preview page and the assets to a directory:
//!
//! ```text
//! cargo run -p weldid-ui --example preview -- <out_dir>
//! ```
//!
//! Pages land at `<out_dir>/<name>.<locale>.html`, assets at
//! `<out_dir>/assets/` and `<out_dir>/staff/assets/` (the pages link them by
//! absolute path, so serve the directory over HTTP), plus an `index.html`.
//! A few pages are also rendered with an accent colour (`*-brand`).
//! `tools/screenshots.cjs` serves the directory with the real CSP and takes
//! light and dark screenshots.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use weldid_core::avatar::{Avatar, PATH_PREFIX};
use weldid_ui::{Branding, Ui, preview};

fn write_assets(ui: &Ui, out: &Path) -> std::io::Result<()> {
    for prefix in ["assets", "staff/assets"] {
        let dir = out.join(prefix);
        fs::create_dir_all(&dir)?;
        for asset in ui.assets() {
            fs::write(dir.join(&asset.path), &asset.bytes)?;
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(std::env::args().nth(1).ok_or("usage: preview <out_dir>")?);
    let ui = Ui::new(Branding::default())?;
    let branded = preview::preview_ui(Branding {
        accent: Some("#4f46e5".to_owned()),
        ..Branding::default()
    })?;
    write_assets(&ui, &out)?;
    write_assets(&branded, &out)?;

    // The letter avatar in the account menu.
    let avatars = out.join(PATH_PREFIX.trim_matches('/'));
    fs::create_dir_all(&avatars)?;
    for sample in preview::samples() {
        let file = sample
            .common
            .user_avatar
            .and_then(|path| path.strip_prefix(PATH_PREFIX));
        if let Some(avatar) = file.and_then(Avatar::from_file_name) {
            fs::write(avatars.join(avatar.file_name()), avatar.svg())?;
        }
    }

    let mut files = Vec::new();
    for (name, locale, html) in preview::try_all_pages()? {
        files.push((format!("{name}.{}.html", locale.as_str()), html));
    }
    for sample in preview::samples()
        .into_iter()
        .filter(|s| matches!(s.name.as_str(), "login_methods" | "account_password"))
    {
        let html = branded.render(sample.page, weldid_core::locale::Locale::En, &sample.common)?;
        files.push((format!("{}-brand.en.html", sample.name), html));
    }

    let mut index = String::from(
        "<!doctype html><meta charset=utf-8><title>WeldID previews</title><h1>WeldID previews</h1><ul>",
    );
    for (file, html) in files {
        fs::write(out.join(&file), html)?;
        let _ = write!(index, "<li><a href=\"{file}\">{file}</a></li>");
    }
    index.push_str("</ul>");
    fs::write(out.join("index.html"), index)?;
    Ok(())
}
