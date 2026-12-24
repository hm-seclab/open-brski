#[derive(Debug, Clone, Default)]
pub struct ValidityCtx<'a> {
    pub serial: Option<&'a str>,
    /// The idevid-issuer of the pledge's own IDevID: its authority key identifier extension
    /// (draft-ietf-anima-rfc8366bis). A voucher carrying idevid-issuer must match it exactly.
    pub idevid_issuer: Option<&'a [u8]>,
    /// The nonce the pledge sent in its voucher request.
    pub nonce: Option<&'a [u8]>,
}
