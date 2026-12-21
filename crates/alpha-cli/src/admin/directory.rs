//! Local, positional labels are independent of keys, client profiles and
//! the reports sent to a preceding server. They are not network input.
use std::{fs, path::Path};

use super::{save_json, Result};

type Labels = [String; 10];

pub(super) fn read(dir: &Path) -> Result<Labels> {
    match fs::read(dir.join("labels.json")) {
        Ok(data) => Ok(serde_json::from_slice(&data)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Labels::default()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn set(dir: &Path, index: u8, expected: &str, value: String) -> Result<()> {
    let mut labels = read(dir)?;
    let name = labels.get_mut(usize::from(index)).ok_or("invalid node")?;
    if name != expected {
        return Err("label already changed".into());
    }
    *name = value;
    save_json(&dir.join("labels.json"), &labels)
}

#[cfg(test)]
mod tests {
    use super::super::tests::Temp;
    use super::*;

    #[test]
    fn names_are_local_atomic_and_can_be_cleared() {
        let dir = Temp::new();
        set(&dir.0, 1, "", "Стокгольм".into()).unwrap();
        set(&dir.0, 9, "", "Резерв".into()).unwrap();
        assert!(set(&dir.0, 1, "", "Москва".into()).is_err());
        assert!(set(&dir.0, 10, "", "x".into()).is_err());
        assert_eq!(read(&dir.0).unwrap()[1], "Стокгольм");
        set(&dir.0, 1, "Стокгольм", "".into()).unwrap();
        assert!(read(&dir.0).unwrap()[1].is_empty());
        assert_eq!(read(&dir.0).unwrap()[9], "Резерв");
        fs::write(dir.0.join("labels.json"), b"[]").unwrap();
        assert!(set(&dir.0, 1, "", "x".into()).is_err());
    }
}
