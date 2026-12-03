
use aes_gcm::{
    aead::{Aead, Generate, Key, KeyInit, Payload},
    Aes256Gcm, Error, Nonce,
};

use crate::tpm::TPM;
use crate::errors::errors::CustomError;

pub struct CryptoEngine {
    aes256nonce_len: usize,
    tpm_device: TPM,
}

impl CryptoEngine {
    pub fn new() -> Result<Self, CustomError> {
        let device= TPM::new();

        let loaded_device = match device {
            Ok(tpm) => tpm,
            Err(e) => return Err(e),
        };

        Ok(CryptoEngine { 
            aes256nonce_len: 12, // AES-GCM standard nonce length
            tpm_device: loaded_device,
        })
    }

    fn encrypt_AES256(&self, key: &Key<Aes256Gcm>, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::generate(); // new for every encryption
        let ciphertext = cipher.encrypt(&nonce, Payload { msg: plaintext, aad })?;

        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    fn decrypt_AES256(&self, key: &Key<Aes256Gcm>, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let (nonce, ciphertext) = blob.split_at_checked(self.aes256nonce_len).ok_or(Error)?;
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| Error)?;
        let cipher = Aes256Gcm::new(key);
        cipher.decrypt(&nonce.into(), Payload { msg: ciphertext, aad })
    }

    fn generate_key_AES256(&self) -> Key<Aes256Gcm> {
        /*
            Need to add logic to use the TPM to store the key. Left blank while the database engine, which handles the key-loading, is developed
        */
        Key::<Aes256Gcm>::generate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_cycle_test() {
        let engine = match CryptoEngine::new() {
            Ok(e) => e,
            Err(e) => {
                panic!("Failed to initialize CryptoEngine: {}", e.err_content);
            }
        };
        let key = Key::<Aes256Gcm>::generate();

        let plaintext = b"Hello, world!";
        let aad = b"";

        let result= engine.encrypt_AES256(&key, plaintext, aad);

        assert!(result.is_ok());
        
        let blob = result.unwrap();

        let decoded = engine.decrypt_AES256(&key, &blob, aad);
        
        assert!(decoded.is_ok());

        let decrypted = decoded.unwrap();

        assert_eq!(decrypted, plaintext);
    }
}