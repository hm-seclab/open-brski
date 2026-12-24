use figment::value::magic::RelativePathBuf;

/// Services listen on the loopback interface unless configured otherwise.
pub fn default_bind_address() -> String {
    "127.0.0.1".to_owned()
}

pub fn parse_relative_path_buf(r: &str) -> Result<RelativePathBuf, String> {
    let buf = RelativePathBuf::from(r);

    if buf.relative().exists() {
        Ok(buf)
    } else {
        Err(format!("Path {:?} does not exist", r))
    }
}
