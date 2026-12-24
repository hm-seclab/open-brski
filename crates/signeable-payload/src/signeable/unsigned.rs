use core::fmt::Debug;

use crate::header::HeaderSet;

use super::{signeable::Signeable, signer_verifyer::SignerVerifyer};

pub struct Unsigned<T> {
    payload: T,
    header: HeaderSet,
    content_type: Option<String>,
}

impl<T: Debug> Debug for Unsigned<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unsigned")
            .field("payload", &self.payload)
            .field("header", &self.header)
            .field("content_type", &self.content_type)
            .finish()
    }
}

impl<T> Unsigned<T> {
    pub fn new(payload: T, header: HeaderSet) -> Self {
        Unsigned {
            payload,
            header,
            content_type: None,
        }
    }

    /// The media type of the signed artifact, for the HTTP Content-Type. It is kept apart from
    /// the `cty` header parameter, which describes the payload (RFC 7515 section 4.1.10,
    /// RFC 9052 section 3.1), not the signed object.
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub fn header(&self) -> &HeaderSet {
        &self.header
    }

    pub fn payload(&self) -> &T {
        &self.payload
    }

    pub fn into_signeable(self, signer: impl SignerVerifyer<T> + 'static) -> Signeable<T> {
        Signeable::new(self.payload, self.header, signer).with_content_type(self.content_type)
    }

    pub fn into_signeable_boxed(self, signer: Box<dyn SignerVerifyer<T>>) -> Signeable<T> {
        Signeable::new_boxed(self.payload, self.header, signer).with_content_type(self.content_type)
    }
}
