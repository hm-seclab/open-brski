#[derive(Debug, Clone, Default)]
pub struct ValidityCtx<'a> {
    pub serial: Option<&'a str>,
    pub idevid_isser_kid: Option<&'a str>,
    /// The nonce the pledge sent in its voucher request.
    pub nonce: Option<&'a [u8]>,
}
