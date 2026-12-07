//! The polkit authentication agent. polkit asks us (`BeginAuthentication`) when an action needs a password; we show
//! `memrium_askpass` and hand what was typed to polkit's own setuid helper, which checks it with PAM and tells polkit
//! the result itself. The password never goes over the bus and is not kept.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zbus::zvariant::{OwnedValue, Value};

const PATH: &str = "/ua/memrium/PolicyKitAgent";
const SOCKET: &str = "/run/polkit/agent-helper.socket";
const HELPERS: [&str; 3] = ["/run/wrappers/bin/polkit-agent-helper-1", "/usr/lib/polkit-1/polkit-agent-helper-1", "/usr/libexec/polkit-agent-helper-1"];
const TRIES: usize = 3;

#[derive(zbus::DBusError, Debug)]
#[zbus(prefix = "org.freedesktop.PolicyKit1.Error")]
enum Error {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    Cancelled(String),
}

/// One question being asked.
#[derive(Default)]
struct Asking {
    cancelled: bool,
    dialog: Option<Child>,
}

#[derive(Default)]
struct Agent {
    asking: Arc<Mutex<HashMap<String, Asking>>>,
    /// one dialog at a time
    turn: Arc<Mutex<()>>,
}

type Identity = (String, HashMap<String, OwnedValue>);

#[zbus::interface(name = "org.freedesktop.PolicyKit1.AuthenticationAgent")]
impl Agent {
    #[allow(clippy::too_many_arguments)]
    async fn begin_authentication(&self, action_id: String, message: String, _icon_name: String, _details: HashMap<String, String>, cookie: String, identities: Vec<Identity>) -> Result<(), Error> {
        let uids: Vec<u32> = identities.iter().filter(|(kind, _)| kind == "unix-user").filter_map(|(_, d)| d.get("uid").and_then(|v| u32::try_from(v).ok())).collect();
        let user = choose(&uids, own_uid()).and_then(user_name).ok_or_else(|| Error::Failed("no user who could authorise this".into()))?;
        self.asking.lock().unwrap().insert(cookie.clone(), Asking::default());
        let (asking, turn) = (self.asking.clone(), self.turn.clone());
        let c = cookie.clone();
        let result = blocking::unblock(move || {
            let _turn = turn.lock().unwrap_or_else(|e| e.into_inner());
            authenticate(&asking, &c, &user, &message, &action_id)
        })
        .await;
        self.asking.lock().unwrap().remove(&cookie);
        result
    }

    async fn cancel_authentication(&self, cookie: String) {
        if let Some(a) = self.asking.lock().unwrap().get_mut(&cookie) {
            a.cancelled = true;
            if let Some(d) = &mut a.dialog {
                let _ = d.kill();
            }
        }
    }
}

/// Who types the password: the person at the seat when they may, otherwise the first who may.
fn choose(uids: &[u32], me: Option<u32>) -> Option<u32> {
    me.filter(|m| uids.contains(m)).or_else(|| uids.first().copied())
}

fn own_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().next()?.parse().ok()
}

fn user_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    name_in(&passwd, uid)
}

fn name_in(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let (name, _, id) = (f.next()?, f.next()?, f.next()?);
        (id.parse() == Ok(uid)).then(|| name.to_string())
    })
}

fn authenticate(asking: &Mutex<HashMap<String, Asking>>, cookie: &str, user: &str, message: &str, action: &str) -> Result<(), Error> {
    let mut wrong = false;
    for _ in 0..TRIES {
        let mut helper = Helper::start(user, cookie).map_err(|e| Error::Failed(format!("polkit's helper could not be started: {e}")))?;
        let mut said = String::new();
        loop {
            let Some(line) = helper.line() else { return Err(Error::Failed("polkit's helper ended without an answer".into())) };
            let (word, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            match word {
                "PAM_PROMPT_ECHO_OFF" | "PAM_PROMPT_ECHO_ON" => {
                    let detail = format!("{action} · {user}");
                    let error = if !said.is_empty() { said.clone() } else if wrong { "That password was not right.".into() } else { String::new() };
                    let Some(mut answer) = ask(asking, cookie, message, &detail, &error) else { return Err(Error::Cancelled("cancelled".into())) };
                    answer.push('\n');
                    let sent = helper.write(answer.as_bytes());
                    wipe(answer);
                    sent.map_err(|e| Error::Failed(e.to_string()))?;
                }
                "PAM_ERROR_MSG" | "PAM_TEXT_INFO" => said = unescape(rest),
                "SUCCESS" => return Ok(()),
                "FAILURE" => break,
                _ => {}
            }
        }
        wrong = true;
    }
    Err(Error::Failed("authentication failed".into()))
}

/// Overwrite a secret before its memory is given back.
fn wipe(secret: String) {
    let mut bytes = secret.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

/// The dialog. `None` when it was dismissed, or polkit took the question back.
fn ask(asking: &Mutex<HashMap<String, Asking>>, cookie: &str, message: &str, detail: &str, error: &str) -> Option<String> {
    let program = std::env::var("MEMRIUM_ASKPASS").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "memrium_askpass".into());
    let mut command = Command::new(program);
    command.arg(message).args(["--title", "Authentication required", "--detail", detail]).stdin(Stdio::null()).stdout(Stdio::piped());
    if !error.is_empty() {
        command.args(["--error", error]);
    }
    let mut child = command.spawn().map_err(|e| eprintln!("agent: cannot show the password dialog: {e}")).ok()?;
    let mut out = child.stdout.take()?;
    {
        let mut all = asking.lock().unwrap();
        let a = all.get_mut(cookie)?;
        if a.cancelled {
            let _ = child.kill();
        }
        a.dialog = Some(child);
    }
    let mut text = String::new();
    out.read_to_string(&mut text).ok()?;
    let mut child = asking.lock().unwrap().get_mut(cookie)?.dialog.take()?;
    let status = child.wait().ok()?;
    if !status.success() {
        return None;
    }
    if text.ends_with('\n') {
        text.pop();
    }
    Some(text)
}

/// polkit's helper: a socket that systemd answers (polkit 127 and later), or the setuid program.
enum Helper {
    Socket(BufReader<UnixStream>),
    Program(Child, BufReader<std::process::ChildStdout>),
}

impl Helper {
    fn start(user: &str, cookie: &str) -> std::io::Result<Helper> {
        if Path::new(SOCKET).exists() {
            let mut s = UnixStream::connect(SOCKET)?;
            write!(s, "{user}\n{cookie}\n")?;
            return Ok(Helper::Socket(BufReader::new(s)));
        }
        let program = HELPERS.iter().find(|p| Path::new(p).exists()).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "polkit-agent-helper-1 is not installed"))?;
        let mut child = Command::new(program).arg(user).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        child.stdin.as_mut().expect("piped").write_all(format!("{cookie}\n").as_bytes())?;
        let out = BufReader::new(child.stdout.take().expect("piped"));
        Ok(Helper::Program(child, out))
    }

    fn line(&mut self) -> Option<String> {
        let mut line = String::new();
        let n = match self {
            Helper::Socket(r) => r.read_line(&mut line),
            Helper::Program(_, r) => r.read_line(&mut line),
        };
        n.ok().filter(|n| *n > 0).map(|_| line.trim_end_matches('\n').to_string())
    }

    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Helper::Socket(r) => r.get_mut().write_all(bytes),
            Helper::Program(c, _) => c.stdin.as_mut().expect("piped").write_all(bytes),
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        if let Helper::Program(c, _) = self {
            // closing its input ends it
            drop(c.stdin.take());
            let _ = c.wait();
        }
    }
}

/// The helper writes PAM's texts with C escapes.
fn unescape(s: &str) -> String {
    s.replace("\\n", " ").replace("\\t", " ").replace("\\\"", "\"").replace("\\\\", "\\").trim().to_string()
}

fn subject(process: Option<u32>) -> Result<(String, HashMap<String, Value<'static>>), String> {
    let mut details = HashMap::new();
    if let Some(pid) = process {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|e| format!("process {pid}: {e}"))?;
        let start = start_time(&stat).ok_or("cannot read the process's start time")?;
        details.insert("pid".to_string(), Value::from(pid));
        details.insert("start-time".to_string(), Value::from(start));
        return Ok(("unix-process".into(), details));
    }
    let id = std::env::var("XDG_SESSION_ID").map_err(|_| "XDG_SESSION_ID is not set: not a login session")?;
    details.insert("session-id".to_string(), Value::from(id));
    Ok(("unix-session".into(), details))
}

/// Field 22 of `/proc/<pid>/stat`, counted past the program's name (which may hold spaces and brackets).
fn start_time(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

fn locale() -> String {
    ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty())).unwrap_or_else(|| "C".into())
}

/// Registers with polkit and answers until the process asked for (or the session bus's owner of the session) is gone.
pub fn serve(process: Option<u32>) -> Result<(), String> {
    let subject = subject(process)?;
    let conn = zbus::blocking::connection::Builder::system().and_then(|b| b.serve_at(PATH, Agent::default())).and_then(|b| b.build()).map_err(|e| e.to_string())?;
    let register = |conn: &zbus::blocking::Connection| -> Result<(), String> {
        conn.call_method(Some("org.freedesktop.PolicyKit1"), "/org/freedesktop/PolicyKit1/Authority", Some("org.freedesktop.PolicyKit1.Authority"), "RegisterAuthenticationAgent", &(&subject, locale(), PATH)).map(|_| ()).map_err(|e| e.to_string())
    };
    let owner = |conn: &zbus::blocking::Connection| -> Option<String> {
        conn.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "GetNameOwner", &("org.freedesktop.PolicyKit1",)).ok()?.body().deserialize().ok()
    };
    register(&conn)?;
    eprintln!("agent: asking for administrator passwords");
    let mut known = owner(&conn);
    // the session this was started in (the agent must not outlive it: a new login registers its own)
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").and_then(|_| zbus::blocking::Connection::session().ok());
    loop {
        std::thread::sleep(Duration::from_secs(5));
        if process.is_some_and(|pid| !Path::new(&format!("/proc/{pid}")).exists()) {
            return Ok(());
        }
        if bus.as_ref().is_some_and(|b| b.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "GetId", &()).is_err()) {
            std::process::exit(0);
        }
        // polkit was restarted: it forgot us
        let now = owner(&conn);
        if now.is_some() && now != known {
            match register(&conn) {
                Ok(()) => known = now,
                Err(e) => eprintln!("agent: could not register with polkit again: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_person_at_the_seat_is_preferred() {
        assert_eq!(choose(&[0, 1000], Some(1000)), Some(1000));
        assert_eq!(choose(&[0], Some(1000)), Some(0));
        assert_eq!(choose(&[], Some(1000)), None);
    }

    #[test]
    fn names_and_start_times() {
        assert_eq!(name_in("root:x:0:0::/root:/bin/sh\nann:x:1000:100::/home/ann:/bin/sh\n", 1000).as_deref(), Some("ann"));
        let stat = format!("42 (a ) b) S {}", (4..=40).map(|n| n.to_string()).collect::<Vec<_>>().join(" "));
        assert_eq!(start_time(&stat), Some(22));
        assert!(own_uid().is_some());
    }
}
