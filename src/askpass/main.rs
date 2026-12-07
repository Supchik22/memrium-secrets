//! Memrium Askpass: a small window that asks for one password and prints it on stdout (nothing on Esc, Cancel or when the
//! window is closed; the exit code tells). `memrium_secrets` runs it to unlock the vault and to ask for network passwords:
//! `memrium_askpass "Password for Home"`.

use chebrium::app::{self, App, Config, Host};
use chebrium::draw::Align;
use chebrium::input::{Key, KeyMods};
use chebrium::ui::Ui;
use std::sync::{Arc, Mutex};

struct Ask {
    /// the question, wrapped to the window
    message: Vec<String>,
    /// a quieter line under it, and what went wrong last time
    detail: String,
    error: String,
    value: String,
    started: bool,
    answer: Arc<Mutex<Option<String>>>,
}

impl App for Ask {
    fn draw(&mut self, ui: &mut Ui<'_>, size: [f32; 2], host: &mut Host) {
        let (w, ink) = (size[0], ui.ink);
        // the field is always being typed in: a click elsewhere or Esc only ends one edit
        if !self.started || !ui.editing() {
            ui.begin_edit("password", &self.value);
            self.started = true;
        }
        ui.glyph(34.0, 38.0, 22.0, "lock", ink, 0.9);
        let mut y = 44.0;
        for line in &self.message {
            ui.text(58.0, y, line, 14.5, true, ink, 0.95, Align::Left);
            y += LINE;
        }
        if !self.detail.is_empty() {
            ui.text_raw(58.0, y, &self.detail, 11.5, false, ink, 0.55, Align::Left);
            y += LINE;
        }
        let field = [24.0, y + 6.0, w - 48.0, 36.0];
        let entered = ui.password_field(field, "password", &mut self.value);
        let cancel = [w - 24.0 - 96.0 - 8.0 - 96.0, size[1] - 24.0 - 32.0, 96.0, 32.0];
        let ok = [w - 24.0 - 96.0, size[1] - 24.0 - 32.0, 96.0, 32.0];
        if !self.error.is_empty() {
            let red = ui.tone(chebrium::style::Tone::Danger);
            ui.text_raw(24.0, field[1] + 58.0, &self.error, 12.0, false, red, 1.0, Align::Left);
        }
        let pressed = ui.button(ok, "OK", true);
        if ui.button(cancel, "Cancel", false) {
            host.quit = true;
        } else if (entered || pressed) && !self.value.is_empty() {
            *self.answer.lock().unwrap() = Some(std::mem::take(&mut self.value));
            host.quit = true;
        }
    }

    fn key(&mut self, key: Key, _mods: KeyMods, host: &mut Host) {
        if key == Key::Esc {
            host.quit = true;
        }
    }
}

const WIDTH: u32 = 440;
const LINE: f32 = 20.0;

/// `text` in lines of at most `width` characters, cut between words; at most `lines` of them.
fn wrap(text: &str, width: usize, lines: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match out.last_mut() {
            Some(l) if l.chars().count() + 1 + word.chars().count() <= width => {
                l.push(' ');
                l.push_str(word);
            }
            _ => out.push(word.chars().take(width).collect()),
        }
    }
    if out.len() > lines {
        out.truncate(lines);
        out[lines - 1].push('…');
    }
    out
}

/// `memrium_askpass <message> [--title T] [--detail D] [--error E]`
fn main() {
    let mut args = std::env::args().skip(1);
    let message = args.next().unwrap_or_else(|| "Password".into());
    let (mut title, mut detail, mut error) = ("Memrium Secrets".to_string(), String::new(), String::new());
    while let (Some(flag), Some(value)) = (args.next(), args.next()) {
        match flag.as_str() {
            "--title" => title = value,
            "--detail" => detail = value,
            "--error" => error = value,
            _ => {}
        }
    }
    let message = wrap(&message, 46, 5);
    let detail = wrap(&detail, 60, 1).pop().unwrap_or_default();
    let error = wrap(&error, 60, 1).pop().unwrap_or_default();
    let height = 180 + (message.len().max(1) - 1) as u32 * LINE as u32 + if detail.is_empty() { 0 } else { LINE as u32 } + if error.is_empty() { 0 } else { 16 };
    let answer = Arc::new(Mutex::new(None));
    let mut config = Config::new(&title, "memrium-askpass").size(WIDTH, height);
    config.resizable = false;
    app::run(config, Ask { message, detail, error, value: String::new(), started: false, answer: answer.clone() });
    let taken = answer.lock().unwrap().take();
    match taken {
        Some(pw) => println!("{pw}"),
        None => std::process::exit(1),
    }
}
