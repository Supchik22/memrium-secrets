//! Removable drives: when UDisks reports a file system on a drive that wants to be mounted by itself (a USB stick, a
//! card), it is mounted and a notification says so. Files shows it under Devices and ejects it.

use std::collections::HashMap;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const UDISKS: &str = "org.freedesktop.UDisks2";
const BLOCK: &str = "org.freedesktop.UDisks2.Block";
const FILESYSTEM: &str = "org.freedesktop.UDisks2.Filesystem";

type Interfaces = HashMap<String, HashMap<String, OwnedValue>>;

pub fn watch() -> zbus::Result<()> {
    let conn = zbus::blocking::Connection::system()?;
    let objects = zbus::blocking::Proxy::new(&conn, UDISKS, "/org/freedesktop/UDisks2", "org.freedesktop.DBus.ObjectManager")?;
    for message in objects.receive_signal("InterfacesAdded")? {
        let Ok((path, mut added)) = message.body().deserialize::<(OwnedObjectPath, Interfaces)>() else { continue };
        // the file system may be found after the device itself was announced: then the device's facts are asked for
        if added.contains_key(FILESYSTEM) && !added.contains_key(BLOCK) {
            match conn.call_method(Some(UDISKS), &path, Some("org.freedesktop.DBus.Properties"), "GetAll", &(BLOCK,)).and_then(|r| r.body().deserialize::<HashMap<String, OwnedValue>>()) {
                Ok(block) => {
                    added.insert(BLOCK.into(), block);
                }
                Err(e) => eprintln!("agent: cannot read {}: {e}", path.as_str()),
            }
        }
        let Some(label) = wanted(&added, std::env::var_os("MEMRIUM_AUTOMOUNT_ALL").is_some()) else { continue };
        let options: HashMap<&str, Value> = HashMap::new();
        match conn.call_method(Some(UDISKS), &path, Some(FILESYSTEM), "Mount", &(options,)) {
            Ok(reply) => {
                let at: String = reply.body().deserialize().unwrap_or_default();
                let name = if label.is_empty() { at.rsplit('/').next().unwrap_or("Drive").to_string() } else { label };
                notify("Drive connected", &format!("{name} is ready in Files, under Devices."));
            }
            Err(e) => eprintln!("agent: could not mount {}: {e}", path.as_str()),
        }
    }
    Ok(())
}

/// The label of a newly appeared file system that is to be mounted; `None` for everything else (the computer's own
/// disks, partitions marked to be left alone, things that are no file system).
fn wanted(added: &Interfaces, all: bool) -> Option<String> {
    let block = added.get(BLOCK)?;
    added.get(FILESYSTEM)?;
    let flag = |name: &str| block.get(name).and_then(|v| bool::try_from(v).ok()).unwrap_or(false);
    if flag("HintIgnore") || (!all && (flag("HintSystem") || !flag("HintAuto"))) {
        return None;
    }
    Some(block.get("IdLabel").and_then(|v| <&str>::try_from(v).ok()).unwrap_or_default().to_string())
}

fn notify(title: &str, body: &str) {
    let sent = zbus::blocking::Connection::session().and_then(|c| {
        let actions: [&str; 0] = [];
        let hints: HashMap<&str, Value> = HashMap::new();
        c.call_method(Some("org.freedesktop.Notifications"), "/org/freedesktop/Notifications", Some("org.freedesktop.Notifications"), "Notify", &("Files", 0u32, "drive-removable-media", title, body, &actions[..], hints, 6000i32)).map(|_| ())
    });
    if let Err(e) = sent {
        eprintln!("agent: no notification: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(auto: bool, system: bool, ignore: bool, filesystem: bool) -> Interfaces {
        let v = |b: bool| OwnedValue::from(b);
        let mut i = Interfaces::new();
        i.insert(BLOCK.into(), HashMap::from([("HintAuto".into(), v(auto)), ("HintSystem".into(), v(system)), ("HintIgnore".into(), v(ignore))]));
        if filesystem {
            i.insert(FILESYSTEM.into(), HashMap::new());
        }
        i
    }

    #[test]
    fn only_removable_file_systems_are_mounted() {
        assert!(wanted(&block(true, false, false, true), false).is_some());
        assert!(wanted(&block(false, false, false, true), false).is_none());
        assert!(wanted(&block(true, true, false, true), false).is_none());
        assert!(wanted(&block(true, false, true, true), false).is_none());
        assert!(wanted(&block(true, false, false, false), false).is_none());
    }
}
