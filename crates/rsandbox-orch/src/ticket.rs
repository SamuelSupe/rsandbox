use crate::error::{OrchError, Result};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
const TICKET_KEY_DOMAIN: &[u8] = b"rsandbox-orch-lease-ticket-hmac-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseTicketClaims {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub node_id: String,
    pub lease_epoch: u64,
    pub exp_unix: i64,
}

#[derive(Clone)]
pub struct TicketSigner {
    key: Option<Arc<Zeroizing<[u8; 32]>>>,
}

impl std::fmt::Debug for TicketSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TicketSigner")
            .field("configured", &self.key.is_some())
            .finish()
    }
}

impl TicketSigner {
    pub fn new(secret: impl AsRef<[u8]>) -> Self {
        let raw = secret.as_ref();
        if raw.is_empty() {
            return Self { key: None };
        }
        // Derive a dedicated 32-byte domain-separated HMAC key so raw cluster_token is never reused directly.
        let mut mac = HmacSha256::new_from_slice(TICKET_KEY_DOMAIN).expect("static HMAC key");
        mac.update(raw);
        let mut derived = [0u8; 32];
        derived.copy_from_slice(&mac.finalize().into_bytes());
        Self {
            key: Some(Arc::new(Zeroizing::new(derived))),
        }
    }

    fn key_bytes(&self) -> Result<&[u8; 32]> {
        self.key
            .as_deref()
            .map(|k| &**k)
            .ok_or_else(|| OrchError::unauthorized("ticket signer secret must not be empty"))
    }

    pub fn sign(
        &self,
        sandbox_id: &str,
        rsandbox_id: &str,
        node_id: &str,
        lease_epoch: u64,
        ttl_secs: u64,
    ) -> Result<(String, DateTime<Utc>)> {
        let _ = self.key_bytes()?;
        let ttl = ttl_secs.clamp(5, 3600) as i64;
        let exp = Utc::now() + Duration::seconds(ttl);
        let claims = LeaseTicketClaims {
            sandbox_id: sandbox_id.to_string(),
            rsandbox_id: rsandbox_id.to_string(),
            node_id: node_id.to_string(),
            lease_epoch,
            exp_unix: exp.timestamp(),
        };
        let payload = serde_json::to_vec(&claims)?;
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
        let sig = self.compute_mac(payload_b64.as_bytes())?;
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        Ok((format!("{payload_b64}.{sig_b64}"), exp))
    }

    pub fn verify(&self, token: &str) -> Result<LeaseTicketClaims> {
        let key = self.key_bytes()?;
        let (payload_b64, sig_b64) = token
            .split_once('.')
            .ok_or_else(|| OrchError::unauthorized("malformed lease ticket"))?;
        let expected_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| OrchError::unauthorized("invalid ticket signature encoding"))?;

        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|_| OrchError::internal("invalid HMAC key"))?;
        mac.update(payload_b64.as_bytes());
        mac.verify_slice(&expected_sig)
            .map_err(|_| OrchError::unauthorized("invalid lease ticket signature"))?;

        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| OrchError::unauthorized("invalid ticket payload encoding"))?;
        let claims: LeaseTicketClaims = serde_json::from_slice(&payload)
            .map_err(|_| OrchError::unauthorized("corrupted lease ticket payload"))?;

        if Utc::now().timestamp() > claims.exp_unix {
            return Err(OrchError::unauthorized("lease ticket expired"));
        }
        Ok(claims)
    }

    fn compute_mac(&self, data: &[u8]) -> Result<[u8; 32]> {
        let key = self.key_bytes()?;
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|_| OrchError::internal("invalid HMAC key"))?;
        mac.update(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_sign_verify_and_tamper_reject() {
        let signer = TicketSigner::new("super-cluster-secret");
        let (tok, _) = signer
            .sign("orch_1", "sbx_abc", "worker-a", 4, 60)
            .unwrap();
        let claims = signer.verify(&tok).unwrap();
        assert_eq!(claims.sandbox_id, "orch_1");
        assert_eq!(claims.rsandbox_id, "sbx_abc");
        assert_eq!(claims.node_id, "worker-a");
        assert_eq!(claims.lease_epoch, 4);

        let wrong = TicketSigner::new("other-secret");
        assert!(wrong.verify(&tok).is_err());
        assert!(signer.verify(&format!("{tok}x")).is_err());
    }
}
