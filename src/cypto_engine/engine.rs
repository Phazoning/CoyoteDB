
use aes_gcm::{
    aead::{Aead, Generate, Key, KeyInit, Payload},
    Aes256Gcm, Error, Nonce,
};

use crate::errors::errors::{CustomError, ErrorType};

pub struct CryptoEngine {
    aes256nonce_len: usize,
}

impl CryptoEngine {
    pub fn new() -> Result<Self, CustomError> {
        Ok(CryptoEngine { 
            aes256nonce_len: 12, // AES-GCM standard nonce length
        })
    }

    pub fn encrypt_AES256(&self, key: &Key<Aes256Gcm>, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::generate(); // new for every encryption
        let ciphertext = cipher.encrypt(&nonce, Payload { msg: plaintext, aad })?;

        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    pub fn decrypt_AES256(&self, key: &Key<Aes256Gcm>, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let (nonce, ciphertext) = blob.split_at_checked(self.aes256nonce_len).ok_or(Error)?;
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| Error)?;
        let cipher = Aes256Gcm::new(key);
        cipher.decrypt(&nonce.into(), Payload { msg: ciphertext, aad })
    }

    pub fn generate_key_AES256() -> Key<Aes256Gcm> {
        Key::<Aes256Gcm>::generate()
    }

    pub fn parse_key_to_bytes(key: Key<Aes256Gcm>) -> Vec<u8> {
        return key.to_vec();
    }

    pub fn load_key_from_bytes(key: &[u8]) -> Result<Key<Aes256Gcm>, CustomError> {
        key.try_into().map_err(|_| CustomError {
        err_type: ErrorType::ParsingCryptoKeyError, // use whichever variant fits
        err_content: format!("AES-256 key must be 32 bytes, got {}", key.len()),
    })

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

    #[test]
    fn key_cycle(){

        let key = CryptoEngine::generate_key_AES256();
        let parsed = CryptoEngine::parse_key_to_bytes(key);

        match CryptoEngine::load_key_from_bytes(&parsed) {
            Ok(_) => {}
            Err(e) => {
                println!("{}{}", "Unable to parse back key, ", e.err_content);
                panic!();
            }
        }
    }
}