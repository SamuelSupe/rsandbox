use crate::error::{OrchError, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
const TICKET_KEY_DOMAIN: &[u8] = b"rsandbox-orch-lease-ticket-hmac-v1";
const PTY_TICKET_DOMAIN_PREFIX: &[u8] = b"pty.";
const MAX_TRACKED_PTY_JTIS: usize = 8192;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseTicketClaims {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub node_id: String,
    pub lease_epoch: u64,
    pub exp_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtyTicketClaims {
    pub purpose: String,
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub node_id: String,
    pub lease_epoch: u64,
    pub exp_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Clone)]
pub struct TicketSigner {
    key: Option<Arc<Zeroizing<[u8; 32]>>>,
    used_pty_jtis: Arc<Mutex<HashMap<String, i64>>>,
}

impl std::fmt::Debug for TicketSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TicketSigner").field("configured", &self.key.is_some()).finish()
    }
}

impl TicketSigner {
    pub fn new(secret: impl AsRef<[u8]>) -> Self {
        let raw = secret.as_ref();
        if raw.is_empty() {
            return Self { key: None, used_pty_jtis: Arc::new(Mutex::new(HashMap::new())) };
        }
        // Derive a dedicated 32-byte domain-separated HMAC key so raw cluster_token is never reused directly.
        let mut mac = HmacSha256::new_from_slice(TICKET_KEY_DOMAIN).expect("static HMAC key");
        mac.update(raw);
        let mut derived = Zeroizing::new([0u8; 32]);
        derived.copy_from_slice(&mac.finalize().into_bytes());
        Self { key: Some(Arc::new(derived)), used_pty_jtis: Arc::new(Mutex::new(HashMap::new())) }
    }

    fn key_bytes(&self) -> Result<&[u8; 32]> {
        self.key.as_deref().map(|k| &**k)
            .ok_or_else(|| OrchError::unauthorized("ticket signer secret must not be empty"))
    }

    fn sign_claims<T: Serialize>(&self, prefix: &[u8], claims: &T) -> Result<String> {
        let key = self.key_bytes()?;
        let payload_b64 = B64.encode(serde_json::to_vec(claims)?);
        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| OrchError::internal("invalid HMAC key"))?;
        mac.update(prefix);
        mac.update(payload_b64.as_bytes());
        let sig_b64 = B64.encode(mac.finalize().into_bytes());
        Ok(format!("{payload_b64}.{sig_b64}"))
    }

    fn verify_claims<T: DeserializeOwned>(&self, prefix: &[u8], token: &str, label: &str) -> Result<T> {
        let key = self.key_bytes()?;
        let (payload_b64, sig_b64) = token.split_once('.')
            .ok_or_else(|| OrchError::unauthorized(format!("malformed {label}")))?;
        let expected_sig = B64.decode(sig_b64)
            .map_err(|_| OrchError::unauthorized(format!("invalid {label} signature encoding")))?;
        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| OrchError::internal("invalid HMAC key"))?;
        mac.update(prefix);
        mac.update(payload_b64.as_bytes());
        mac.verify_slice(&expected_sig)
            .map_err(|_| OrchError::unauthorized(format!("invalid {label} signature")))?;
        let payload = B64.decode(payload_b64)
            .map_err(|_| OrchError::unauthorized(format!("invalid {label} payload encoding")))?;
        serde_json::from_slice(&payload)
            .map_err(|_| OrchError::unauthorized(format!("corrupted {label} payload")))
    }

    pub fn sign(
        &self, sandbox_id: &str, rsandbox_id: &str, node_id: &str, lease_epoch: u64, ttl_secs: u64,
    ) -> Result<(String, DateTime<Utc>)> {
        let exp = Utc::now() + Duration::seconds(ttl_secs.clamp(5, 3600) as i64);
        let claims = LeaseTicketClaims {
            sandbox_id: sandbox_id.to_string(), rsandbox_id: rsandbox_id.to_string(),
            node_id: node_id.to_string(), lease_epoch, exp_unix: exp.timestamp(),
        };
        Ok((self.sign_claims(b"", &claims)?, exp))
    }

    pub fn verify(&self, token: &str) -> Result<LeaseTicketClaims> {
        let claims: LeaseTicketClaims = self.verify_claims(b"", token, "lease ticket")?;
        if Utc::now().timestamp() > claims.exp_unix {
            return Err(OrchError::unauthorized("lease ticket expired"));
        }
        Ok(claims)
    }

    /// Signs a short-lived (default 30s) single-purpose HMAC ticket for WebSocket PTY attach.
    /// Uses a distinct MAC domain prefix (`pty.`) so a `LeaseTicket` can never be replayed as a PTY ticket.
    pub fn sign_pty(
        &self, sandbox_id: &str, rsandbox_id: &str, node_id: &str, lease_epoch: u64, ttl_secs: u64,
    ) -> Result<(String, DateTime<Utc>)> {
        self.sign_pty_with_origin(sandbox_id, rsandbox_id, node_id, lease_epoch, ttl_secs, None)
    }

    pub fn sign_pty_with_origin(
        &self, sandbox_id: &str, rsandbox_id: &str, node_id: &str, lease_epoch: u64, ttl_secs: u64,
        allowed_origin: Option<String>,
    ) -> Result<(String, DateTime<Utc>)> {
        let exp = Utc::now() + Duration::seconds(ttl_secs.clamp(5, 120) as i64);
        let jti = rsandbox::crypto::random_token_hex(16)
            .map_err(|e| OrchError::internal(format!("CSPRNG failed generating PTY ticket jti: {e}")))?;
        let claims = PtyTicketClaims {
            purpose: "pty".to_string(), sandbox_id: sandbox_id.to_string(),
            rsandbox_id: rsandbox_id.to_string(), node_id: node_id.to_string(),
            lease_epoch, exp_unix: exp.timestamp(), allowed_origin, jti: Some(jti),
        };
        Ok((self.sign_claims(PTY_TICKET_DOMAIN_PREFIX, &claims)?, exp))
    }

    pub fn verify_pty(&self, token: &str) -> Result<PtyTicketClaims> {
        let claims: PtyTicketClaims = self.verify_claims(PTY_TICKET_DOMAIN_PREFIX, token, "PTY ticket")?;
        if claims.purpose != "pty" {
            return Err(OrchError::unauthorized("invalid PTY ticket purpose"));
        }
        if Utc::now().timestamp() > claims.exp_unix {
            return Err(OrchError::unauthorized("PTY ticket expired"));
        }
        Ok(claims)
    }

    /// Marks a verified PTY ticket's `jti` (or token digest fallback) as consumed so it cannot be replayed.
    pub fn consume_pty_ticket(&self, token: &str, claims: &PtyTicketClaims) -> Result<()> {
        let now = Utc::now().timestamp();
        let replay_key = match claims.jti.as_deref().filter(|s| !s.is_empty()) {
            Some(jti) => jti.to_string(),
            None => hex::encode(Sha256::digest(token.as_bytes())),
        };
        let mut used = self.used_pty_jtis.lock().unwrap_or_else(|e| e.into_inner());
        used.retain(|_, exp| *exp >= now);
        if used.contains_key(&replay_key) {
            return Err(OrchError::unauthorized("PTY ticket has already been used"));
        }
        if used.len() >= MAX_TRACKED_PTY_JTIS
            && let Some(oldest_k) = used.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k.clone())
        {
            used.remove(&oldest_k);
        }
        used.insert(replay_key, claims.exp_unix);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_sign_verify_and_tamper_reject() {
        let signer = TicketSigner::new("super-cluster-secret");
        let (tok, _) = signer.sign("orch_1", "sbx_abc", "worker-a", 4, 60).unwrap();
        let claims = signer.verify(&tok).unwrap();
        assert_eq!(claims.sandbox_id, "orch_1");
        assert_eq!(claims.rsandbox_id, "sbx_abc");
        assert_eq!(claims.node_id, "worker-a");
        assert_eq!(claims.lease_epoch, 4);

        let wrong = TicketSigner::new("other-secret");
        assert!(wrong.verify(&tok).is_err());
        assert!(signer.verify(&format!("{tok}x")).is_err());
    }

    #[test]
    fn pty_ticket_has_jti_and_rejects_replay() {
        let signer = TicketSigner::new("super-cluster-secret");
        let (tok, _) = signer.sign_pty("orch_1", "sbx_abc", "worker-a", 4, 30).unwrap();
        let claims = signer.verify_pty(&tok).unwrap();
        assert!(claims.jti.as_deref().is_some_and(|j| j.len() == 32));
        signer.consume_pty_ticket(&tok, &claims).unwrap();
        assert!(signer.consume_pty_ticket(&tok, &claims).is_err());
    }
}
