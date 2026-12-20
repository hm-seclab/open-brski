#[derive(Debug, Clone, Default)]
pub struct ValidityCtx<'a> {
    pub serial: Option<&'a str>,
    pub idevid_isser_kid: Option<&'a str>,
    pub nonce: Option<&'a str>,
}
