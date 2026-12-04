use crate::SslConfig;
use prost::{
    bytes::{Buf, BufMut},
    encoding::{self, DecodeContext, WireType},
    DecodeError, Message,
};
use std::ops::{Deref, DerefMut};

/// Local releases through .133 used tag 24 for a boolean. Official 0.33.21+
/// uses it for a string. A generated decoder rejects the other wire type.
#[derive(Clone, Debug, Default)]
pub struct WireSslConfig {
    fields: SslConfig,
    pq_wire: bool,
}

impl WireSslConfig {
    pub fn set_pq_wire(&mut self, value: bool) {
        self.pq_wire = value;
    }
}

impl PartialEq for WireSslConfig {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
    }
}
impl Eq for WireSslConfig {}

impl From<SslConfig> for WireSslConfig {
    fn from(fields: SslConfig) -> Self {
        Self {
            fields,
            pq_wire: false,
        }
    }
}

impl Deref for WireSslConfig {
    type Target = SslConfig;
    fn deref(&self) -> &SslConfig {
        &self.fields
    }
}
impl DerefMut for WireSslConfig {
    fn deref_mut(&mut self) -> &mut SslConfig {
        &mut self.fields
    }
}

impl Message for WireSslConfig {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        self.fields.encode_raw(buf);
        if self.pq_wire {
            if !self.pq_mode.is_empty() {
                encoding::string::encode(24, &self.pq_mode, buf);
            }
        } else if self.acme_fallback {
            encoding::bool::encode(24, &true, buf);
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        match (tag, wire_type) {
            (24, WireType::Varint) => encoding::bool::merge(
                wire_type,
                &mut self.fields.acme_fallback,
                buf,
                ctx,
            ),
            (24, WireType::LengthDelimited) => encoding::string::merge(
                wire_type,
                &mut self.fields.pq_mode,
                buf,
                ctx,
            ),
            _ => self.fields.merge_field(tag, wire_type, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        self.fields.encoded_len()
            + if self.pq_wire && !self.pq_mode.is_empty() {
                encoding::string::encoded_len(24, &self.pq_mode)
            } else if !self.pq_wire && self.acme_fallback {
                encoding::bool::encoded_len(24, &true)
            } else {
                0
            }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, PartialEq, Message)]
    struct Local133 {
        #[prost(bool, tag = "24")]
        fallback: bool,
    }
    #[derive(Clone, PartialEq, Message)]
    struct Official {
        #[prost(string, tag = "24")]
        pq: String,
    }

    #[test]
    fn ssl_round_trips_with_both_deployed_layouts() {
        let old = Local133 { fallback: true };
        let official = Official {
            pq: "require".into(),
        };
        assert!(
            WireSslConfig::decode(old.encode_to_vec().as_slice())
                .unwrap()
                .acme_fallback
        );
        assert_eq!(
            WireSslConfig::decode(official.encode_to_vec().as_slice())
                .unwrap()
                .pq_mode,
            "require"
        );
        let mut ssl: WireSslConfig = SslConfig {
            pq_mode: "require".into(),
            acme_fallback: true,
            ..Default::default()
        }
        .into();
        for official_peer in [false, true] {
            ssl.set_pq_wire(official_peer);
            let bytes = ssl.encode_to_vec();
            assert_eq!(bytes.len(), ssl.encoded_len());
            assert_eq!(WireSslConfig::decode(bytes.as_slice()).unwrap(), ssl);
            if official_peer {
                assert_eq!(
                    Official::decode(bytes.as_slice()).unwrap(),
                    official
                );
            } else {
                assert_eq!(Local133::decode(bytes.as_slice()).unwrap(), old);
            }
        }
    }
}
