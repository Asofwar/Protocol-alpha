//! Run a fixed router utility. Its output may contain credentials.

use std::{
    io::{ErrorKind, Read},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use nix::fcntl::{fcntl, FcntlArg, OFlag};
use zeroize::Zeroizing;

use super::Result;

pub(super) fn capture(
    cmd: &mut Command,
    limit: usize,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let mut pipe = child.stdout.take().ok_or("missing tool output")?;
        fcntl(&pipe, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(limit));
        let mut chunk = Zeroizing::new([0; 4096]);
        while Instant::now() < deadline {
            match pipe.read(&mut *chunk) {
                Ok(0) => match child.try_wait()? {
                    Some(status) if status.success() => return Ok(bytes),
                    Some(_) => return Err("router utility failed".into()),
                    None => (),
                },
                Ok(n) if bytes.len() + n > limit => return Err("router output too long".into()),
                Ok(n) => {
                    bytes.extend_from_slice(&chunk[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("router utility timed out".into())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_time_and_output_and_discards_errors() {
        let until = Instant::now() + Duration::from_secs(2);
        let mut cmd = Command::new("printf");
        cmd.arg("hidden");
        assert_eq!(&**capture(&mut cmd, 6, until).unwrap(), b"hidden");
        assert_eq!(
            capture(&mut cmd, 5, until).unwrap_err().to_string(),
            "router output too long"
        );
        assert!(capture(Command::new("sleep").arg("10"), 1, Instant::now()).is_err());
        assert!(capture(&mut Command::new("false"), 20, until).is_err());
    }
}
