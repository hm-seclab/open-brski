use core::fmt::Debug;

use serde::Serialize;

use crate::header::HeaderSet;

use super::{raw_signed::RawSigned, signer_verifyer::SignerVerifyer, verifyable::Verifyable};

pub struct Signed<T> {
    raw: RawSigned<T>,
    header: HeaderSet,
    content_type: Option<String>,
    _marker: std::marker::PhantomData<T>,
}

impl<T> Debug for Signed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Signed {{ raw of length: {:?}, header: {:?}, content_type: {:?} }}",
            self.raw.data().len(),
            self.header,
            self.content_type
        )
    }
}

impl Serialize for Signed<()> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_seq(self.raw.data().clone())
    }
}

impl<T: PartialEq> PartialEq for Signed<T> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw && self.header == other.header
    }
}

impl<T: Eq> Eq for Signed<T> {}

impl<T: Clone> Clone for Signed<T> {
    fn clone(&self) -> Self {
        Self {
            raw: self.raw.clone(),
            header: self.header.clone(),
            content_type: self.content_type.clone(),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<T> Signed<T> {
    pub(crate) fn new(data: Vec<u8>, header: HeaderSet) -> Self {
        Self {
            raw: RawSigned::new(data),
            header,
            content_type: None,
            _marker: std::marker::PhantomData,
        }
    }

    /// Sets the media type sent as HTTP Content-Type. It is independent of the `cty` header
    /// parameter, which describes the payload, not the signed object.
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub fn data(&self) -> Vec<u8> {
        self.raw.data()
    }

    pub fn header(&self) -> &HeaderSet {
        &self.header
    }

    pub fn into_verifyable(self, verifier: impl SignerVerifyer<T> + 'static) -> Verifyable<T> {
        Verifyable::new(self.raw.data().clone().to_vec(), verifier)
    }

    pub fn into_raw(self) -> RawSigned<T> {
        self.raw
    }
}

impl<T> AsRef<[u8]> for Signed<T> {
    fn as_ref(&self) -> &[u8] {
        let x = &self.raw;
        x.as_ref()
    }
}

impl<T> From<Vec<u8>> for Signed<T> {
    fn from(data: Vec<u8>) -> Self {
        Self {
            raw: RawSigned::new(data),
            header: HeaderSet::new(),
            content_type: None,
            _marker: std::marker::PhantomData,
        }
    }
}

#[cfg(feature = "axum")]
impl<T> axum::response::IntoResponse for Signed<T> {
    fn into_response(self) -> axum::http::Response<axum::body::Body> {
        let mut res = axum::http::Response::new(self.raw.data().into());
        // An invalid value is dropped rather than turned into a panic.
        if let Some(content_type) = self.content_type.and_then(|c| c.parse().ok()) {
            res.headers_mut().insert("content-type", content_type);
        }
        res
    }
}
