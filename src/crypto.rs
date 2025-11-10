use x25519_dalek::{ReusableSecret, PublicKey};
use rand_core::OsRng;
use hkdf::Hkdf;
use sha2::Sha256;
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng as AesOsRng},
    Aes256Gcm, Nonce
};
use rand_core::RngCore;

pub fn generate_keypair() -> (ReusableSecret, PublicKey) {
    let secret = ReusableSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (secret, public)
}

pub fn encrypt_message(
    my_private_key: &ReusableSecret,
    their_public_key: &PublicKey,
    message: &[u8],
) -> Vec<u8> {
    let shared_secret = my_private_key.diffie_hellman(their_public_key);

    let hk = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&[], &mut okm).expect("32 is a valid length for OKM");

    let cipher = Aes256Gcm::new(&okm.into());

    let mut nonce_bytes = [0u8; 12];
    AesOsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher.encrypt(nonce, message).expect("encryption failure!");

    let mut result = Vec::new();
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    result
}

pub fn decrypt_message(
    my_private_key: &ReusableSecret,
    their_public_key: &PublicKey,
    encrypted_payload: &[u8],
) -> Result<Vec<u8>, String> {
    let shared_secret = my_private_key.diffie_hellman(their_public_key);

    let hk = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&[], &mut okm).expect("32 is a valid length for OKM");

    let cipher = Aes256Gcm::new(&okm.into());

    if encrypted_payload.len() < 12 {
        return Err("Encrypted payload is too short".to_string());
    }

    let (nonce_bytes, ciphertext) = encrypted_payload.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| e.to_string())
}
