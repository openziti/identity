/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package identity

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/openziti/foundation/v2/tlz"
	"github.com/stretchr/testify/require"
)

func newTlsTestIdentity() (Identity, error) {
	key, certTemplate := mkServerAndClientCert("TLS Config Test", []string{"test.netfoundry.io"})

	keyDer, err := x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
	if err != nil {
		return nil, err
	}

	certDer, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, key.Public(), key)
	if err != nil {
		return nil, err
	}

	keyPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}))
	certPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDer}))

	return LoadIdentity(Config{
		Key:        keyPem,
		Cert:       certPem,
		ServerCert: certPem,
		CA:         certPem,
	})
}

func resetTlzConfig() {
	tlz.SetConfig(nil)
}

func Test_ServerTLSConfig_TlzValues(t *testing.T) {
	t.Run("a process with no tlz config gets the built-in values", func(t *testing.T) {
		req := require.New(t)
		tlz.SetConfig(nil)
		id, err := newTlsTestIdentity()
		req.NoError(err)

		tlsConfig := id.ServerTLSConfig()

		req.NotNil(tlsConfig)
		req.Equal(uint16(tls.VersionTLS12), tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
		req.Nil(tlsConfig.CurvePreferences)
		req.Equal(tlz.GetCipherSuites(), tlsConfig.CipherSuites)
	})

	t.Run("a tlz config sets all four values", func(t *testing.T) {
		req := require.New(t)
		t.Cleanup(resetTlzConfig)
		tlz.SetConfig(&tlz.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		})
		id, err := newTlsTestIdentity()
		req.NoError(err)

		tlsConfig := id.ServerTLSConfig()

		req.NotNil(tlsConfig)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
		req.Equal([]tls.CurveID{tls.X25519MLKEM768}, tlsConfig.CurvePreferences)
		req.Equal([]uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}, tlsConfig.CipherSuites)
	})
}

func Test_ClientTLSConfig_TlzValues(t *testing.T) {
	t.Run("a process with no tlz config gets the built-in values", func(t *testing.T) {
		req := require.New(t)
		tlz.SetConfig(nil)
		id, err := newTlsTestIdentity()
		req.NoError(err)

		tlsConfig := id.ClientTLSConfig()

		req.NotNil(tlsConfig)
		req.Equal(uint16(tls.VersionTLS12), tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
		req.Nil(tlsConfig.CurvePreferences)
		req.Equal(tlz.GetCipherSuites(), tlsConfig.CipherSuites)
	})

	t.Run("a tlz config sets all four values", func(t *testing.T) {
		req := require.New(t)
		t.Cleanup(resetTlzConfig)
		tlz.SetConfig(&tlz.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		})
		id, err := newTlsTestIdentity()
		req.NoError(err)

		tlsConfig := id.ClientTLSConfig()

		req.NotNil(tlsConfig)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
		req.Equal([]tls.CurveID{tls.X25519MLKEM768}, tlsConfig.CurvePreferences)
		req.Equal([]uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}, tlsConfig.CipherSuites)
	})

	t.Run("an identity with no CA and no client certificate still returns nil", func(t *testing.T) {
		req := require.New(t)
		t.Cleanup(resetTlzConfig)
		tlz.SetConfig(&tlz.Config{MinVersion: tls.VersionTLS13})
		id := &ID{}

		tlsConfig := id.ClientTLSConfig()

		req.Nil(tlsConfig)
	})
}
