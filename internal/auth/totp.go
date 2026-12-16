package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"
)

const (
	totpDigits = 6
	totpPeriod = 30
	totpSkew   = 1 // allow ±1 time step for clock drift
)

// GenerateTOTPSecret creates a new random TOTP secret (base32 encoded).
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20) // 160-bit key
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// ValidateTOTP checks if the provided code matches the secret.
func ValidateTOTP(secret, code string) bool {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(
		strings.ToUpper(strings.TrimSpace(secret)),
	)
	if err != nil {
		return false
	}

	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return false
	}
	now := time.Now().Unix()
	ok := false
	for i := -totpSkew; i <= totpSkew; i++ {
		t := (now / totpPeriod) + int64(i)
		if subtle.ConstantTimeCompare([]byte(generateCode(key, t)), []byte(code)) == 1 {
			ok = true
		}
	}
	return ok
}

// TOTPProvisioningURI returns the URI for QR code generation.
func TOTPProvisioningURI(secret, username, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		url.PathEscape(issuer), url.PathEscape(username), secret, url.QueryEscape(issuer), totpDigits, totpPeriod)
}

func generateCode(key []byte, counter int64) string {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))

	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0F
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7FFFFFFF
	code = code % uint32(math.Pow10(totpDigits))

	return fmt.Sprintf("%06d", code)
}
