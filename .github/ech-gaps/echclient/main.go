// echclient GETs a URL with real ECH and prints one ECHCLIENT line.
// Usage: echclient <label> <url> <base64 ECHConfigList>
package main

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"
)

func main() {
	label, url, b64 := os.Args[1], os.Args[2], os.Args[3]
	list, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		fmt.Printf("ECHCLIENT %s url=%s error=%q\n", label, url, "bad ECHConfigList: "+err.Error())
		return
	}
	c := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				MinVersion:                     tls.VersionTLS13,
				EncryptedClientHelloConfigList: list,
			},
		},
	}
	resp, err := c.Get(url)
	if err != nil {
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) {
			fmt.Printf("ECHCLIENT %s url=%s error=ech-rejected retry_configs_len=%d detail=%q\n", label, url, len(rej.RetryConfigList), err.Error())
			return
		}
		fmt.Printf("ECHCLIENT %s url=%s error=%q\n", label, url, err.Error())
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	issuer, subject := "", ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		issuer = resp.TLS.PeerCertificates[0].Issuer.String()
		subject = resp.TLS.PeerCertificates[0].Subject.String()
	}
	sni := regexp.MustCompile(`(?m)^sni=\w+`).FindString(string(body))
	name := regexp.MustCompile(`"name":"[^"]*"`).FindString(string(body))
	fmt.Printf("ECHCLIENT %s url=%s status=%d ech_accepted=%t server_name=%q issuer=%q subject=%q trace=%q pkg=%q\n",
		label, url, resp.StatusCode, resp.TLS != nil && resp.TLS.ECHAccepted, resp.TLS.ServerName, issuer, subject, sni, name)
}
