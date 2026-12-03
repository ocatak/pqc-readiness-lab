// Planted findings for code scanners (see code-ground-truth.yaml).
package legacy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

// GO-RSA: RSA key generation
func RSAKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }

// GO-ECDSA: ECDSA key generation
func ECDSAKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

// Post-quantum: ML-KEM-768 (crypto/mlkem, Go 1.24+) - should NOT be reported as vulnerable
func MLKEM() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }
