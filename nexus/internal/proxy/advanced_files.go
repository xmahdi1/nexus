package proxy

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

const caddyFile = "/etc/caddy/Caddyfile"
const proxyFileLimit = 64 << 10

var errProxyOwnership = errors.New("the route or its managed config changed outside Nexus")

type proxyFiles struct {
	Path    string
	Link    string
	Content string
	Present bool
	Linked  bool
}

type proxyCertificate struct {
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expiresAt"`
	Digest    string    `json:"-"`
}

func proxyDigest(data string) string {
	digest := sha256.Sum256([]byte(data))
	return hex.EncodeToString(digest[:])
}

func readProxyFiles(run func(string) (string, error), engine, id string) (proxyFiles, error) {
	file := proxyFiles{Path: caddyFile}
	if engine == "nginx" {
		var err error
		file.Path, file.Link, err = nginxPaths(id)
		if err != nil {
			return file, err
		}
	}
	quoted := shellQuote(file.Path)
	raw, err := run("[ ! -L " + quoted + " ] || exit 1\n" +
		"if [ ! -e " + quoted + " ]; then printf 'absent'; exit 0; fi\n" +
		"[ -f " + quoted + " ] || exit 1\n" +
		fmt.Sprintf("[ \"$(wc -c < %s)\" -le %d ] || exit 1\n", quoted, proxyFileLimit) +
		"printf 'present:' && base64 -w0 -- " + quoted)
	if err != nil {
		return file, errProxyOwnership
	}
	if raw != "absent" {
		encoded, ok := strings.CutPrefix(raw, "present:")
		content, err := base64.StdEncoding.DecodeString(encoded)
		if !ok || err != nil || len(content) > proxyFileLimit {
			return file, errProxyOwnership
		}
		file.Content, file.Present = string(content), true
	}
	if file.Link != "" {
		link := shellQuote(file.Link)
		raw, err := run("if [ -L " + link + " ]; then readlink -- " + link + "; " +
			"elif [ ! -e " + link + " ]; then printf 'absent'; else exit 1; fi")
		if err != nil || (raw != "absent" && raw != file.Path) {
			return file, errProxyOwnership
		}
		file.Linked = raw == file.Path
	}
	if (file.Link == "" && !file.Present) || (file.Link != "" && file.Present != file.Linked) {
		return file, errProxyOwnership
	}
	return file, nil
}

func (f proxyFiles) guard() string {
	name := shellQuote(f.Path)
	var guard string
	if f.Present {
		guard = "[ -f " + name + " ] && [ ! -L " + name + " ] && [ \"$(sha256sum -- " +
			name + " | cut -d ' ' -f1)\" = " + shellQuote(proxyDigest(f.Content)) + " ]"
	} else {
		guard = "[ ! -e " + name + " ] && [ ! -L " + name + " ]"
	}
	if f.Link != "" {
		link := shellQuote(f.Link)
		if f.Linked {
			guard += " && [ -L " + link + " ] && [ \"$(readlink -- " + link + ")\" = " + name + " ]"
		} else {
			guard += " && [ ! -e " + link + " ] && [ ! -L " + link + " ]"
		}
	}
	return guard + " || exit 79\n"
}

func (f proxyFiles) change(remove bool) string {
	name := shellQuote(f.Path)
	if remove && f.Link != "" {
		return "rm -f -- " + shellQuote(f.Link) + " " + name + " || exit 1"
	}
	command := "candidate=$(mktemp " + shellQuote(f.Path+".nexus.XXXXXXXXXX") + ") || exit 1\n" +
		"if ! { cat > \"$candidate\""
	if f.Present {
		command += " && chmod --reference=" + name + " \"$candidate\" && chown --reference=" + name + " \"$candidate\""
	}
	command += " && mv -fT -- \"$candidate\" " + name + "; }; then rm -f -- \"$candidate\"; exit 1; fi\n"
	if f.Link != "" && !f.Linked {
		command += "ln -s -- " + name + " " + shellQuote(f.Link) + " || exit 1"
	}
	return command
}

func checkedCertificate(run func(string) (string, error), rule advancedRule) (proxyCertificate, string, error) {
	if rule.TLS != "certificate" {
		return proxyCertificate{}, "", nil
	}
	paths := rule.certPaths()
	var check strings.Builder
	for _, name := range []string{paths.Cert, paths.Key} {
		location := shellQuote(name)
		check.WriteString("[ -f " + location + " ] && [ -r " + location + " ] || exit 1\n")
		if rule.Engine == "nginx" {
			check.WriteString("case \"$(readlink -f -- " + location + ")\" in " +
				shellQuote("/etc/letsencrypt/archive/"+rule.Certificate+"/") + "*|" + location + ") ;; *) exit 1 ;; esac\n")
		} else {
			check.WriteString("[ \"$(readlink -f -- " + location + ")\" = " + location + " ] || exit 1\n")
		}
	}
	raw, err := run(check.String() + "[ \"$(wc -c < " + shellQuote(paths.Cert) + ")\" -le 16384 ] || exit 1\nbase64 -w0 -- " + shellQuote(paths.Cert))
	if err != nil {
		return proxyCertificate{}, "", errors.New("the certificate and key must be available in the engine's certificate directory")
	}
	certBytes, err := base64.StdEncoding.DecodeString(raw)
	block, _ := pem.Decode(certBytes)
	if err != nil || block == nil || block.Type != "CERTIFICATE" {
		return proxyCertificate{}, "", errors.New("could not read the public certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || cert.VerifyHostname(rule.Domain) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return proxyCertificate{}, "", errors.New("the certificate does not cover this domain or is outside its validity dates")
	}
	digest := proxyDigest(string(certBytes))
	guard := check.String() + "[ \"$(sha256sum -- " + shellQuote(paths.Cert) + " | cut -d ' ' -f1)\" = " + shellQuote(digest) + " ] || exit 79\n"
	return proxyCertificate{Name: rule.Certificate, ExpiresAt: cert.NotAfter, Digest: digest}, guard, nil
}
