// Package crypto implements envelope encryption using AES-256-GCM for data
// and HashiCorp Vault Transit for key encryption.
package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"

	"github.com/hashicorp/vault-client-go"
	"github.com/hashicorp/vault-client-go/schema"
)

// Encrypt encrypts plaintext using envelope encryption:
//  1. Generates a random 32-byte DEK
//  2. Encrypts plaintext with AES-256-GCM using the DEK
//  3. Encrypts the DEK with Vault Transit
//
// Returns (encryptedValue, encryptedDEK, error). Both blobs must be stored;
// neither has meaning without the other.
func Encrypt(ctx context.Context, vc *vault.Client, keyName string, plaintext []byte) (encryptedValue, encryptedDEK []byte, err error) {
	// Generate a fresh DEK for this secret.
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, nil, fmt.Errorf("generate DEK: %w", err)
	}

	// Encrypt the plaintext with AES-256-GCM.
	encVal, err := aesGCMEncrypt(dek, plaintext)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt value: %w", err)
	}

	// Encrypt the DEK with Vault Transit.
	encDEK, err := vaultEncrypt(ctx, vc, keyName, dek)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt DEK with Vault: %w", err)
	}

	// Zero the DEK before returning.
	for i := range dek {
		dek[i] = 0
	}

	return encVal, encDEK, nil
}

// Decrypt reverses Encrypt:
//  1. Decrypts the DEK with Vault Transit
//  2. Decrypts the value with AES-256-GCM
//
// The DEK is zeroed from memory after use.
func Decrypt(ctx context.Context, vc *vault.Client, keyName string, encryptedValue, encryptedDEK []byte) ([]byte, error) {
	// Decrypt the DEK.
	dek, err := vaultDecrypt(ctx, vc, keyName, encryptedDEK)
	if err != nil {
		return nil, fmt.Errorf("decrypt DEK with Vault: %w", err)
	}
	defer func() {
		for i := range dek {
			dek[i] = 0
		}
	}()

	// Decrypt the value.
	plaintext, err := aesGCMDecrypt(dek, encryptedValue)
	if err != nil {
		return nil, fmt.Errorf("decrypt value: %w", err)
	}

	return plaintext, nil
}

// aesGCMEncrypt encrypts plaintext with AES-256-GCM using key.
// Output format: nonce (12 bytes) || ciphertext+tag.
func aesGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// aesGCMDecrypt decrypts data produced by aesGCMEncrypt.
func aesGCMDecrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// vaultEncrypt encrypts plaintext via Vault Transit and returns the raw ciphertext bytes.
// Vault returns a base64-encoded ciphertext prefixed with "vault:v1:"; we store
// this string as bytes for round-trip compatibility.
func vaultEncrypt(ctx context.Context, vc *vault.Client, keyName string, plaintext []byte) ([]byte, error) {
	encoded := base64.StdEncoding.EncodeToString(plaintext)
	resp, err := vc.Secrets.TransitEncrypt(ctx, keyName, schema.TransitEncryptRequest{
		Plaintext: encoded,
	})
	if err != nil {
		return nil, err
	}
	ct, ok := resp.Data["ciphertext"].(string)
	if !ok || ct == "" {
		return nil, fmt.Errorf("vault returned empty ciphertext")
	}
	return []byte(ct), nil
}

// vaultDecrypt decrypts bytes produced by vaultEncrypt.
func vaultDecrypt(ctx context.Context, vc *vault.Client, keyName string, encryptedDEK []byte) ([]byte, error) {
	resp, err := vc.Secrets.TransitDecrypt(ctx, keyName, schema.TransitDecryptRequest{
		Ciphertext: string(encryptedDEK),
	})
	if err != nil {
		return nil, err
	}
	encoded, ok := resp.Data["plaintext"].(string)
	if !ok || encoded == "" {
		return nil, fmt.Errorf("vault returned empty plaintext")
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode vault plaintext: %w", err)
	}
	return decoded, nil
}
