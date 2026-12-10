// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrNoKey means this build carries no release signing key, so updates
// cannot be verified and are refused.
var ErrNoKey = errors.New("this build has no release signing key: updates cannot be verified")

// ParsePublicKey reads an Ed25519 public key in PEM (SubjectPublicKeyInfo).
func ParsePublicKey(b []byte) (ed25519.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, ErrNoKey
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("release signing key: %w", err)
	}
	pk, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("release signing key is not an Ed25519 key")
	}
	return pk, nil
}

// VerifyChecksums checks that sig (base64 of the raw Ed25519 signature, as
// written by `openssl pkeyutl -sign -rawin | base64`) signs checksums.
func VerifyChecksums(pub ed25519.PublicKey, checksums, sig []byte) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("malformed release signature")
	}
	if !ed25519.Verify(pub, checksums, raw) {
		return errors.New("INVALID release signature: the download was not signed by the fr0ntier release key")
	}
	return nil
}

// ChecksumFor returns the sha256 of name in a `sha256sum` style file.
func ChecksumFor(checksums []byte, name string) ([]byte, error) {
	sc := bufio.NewScanner(bytes.NewReader(checksums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			sum, err := hex.DecodeString(f[0])
			if err != nil || len(sum) != 32 {
				return nil, fmt.Errorf("malformed checksum for %s", name)
			}
			return sum, nil
		}
	}
	return nil, fmt.Errorf("%s is not listed in checksums.txt", name)
}

// Extract unpacks a release bundle (tar.gz with a single top directory
// `top`) into dst. Only regular files and directories are accepted; absolute
// paths, ".." and links are rejected so a bundle can never write outside dst.
func Extract(r io.Reader, top, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	files := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean(h.Name)
		if name == top {
			continue
		}
		rel, ok := strings.CutPrefix(name, top+"/")
		if !ok || strings.HasPrefix(name, "/") || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") {
			return fmt.Errorf("unsafe path in bundle: %q", h.Name)
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, io.LimitReader(tr, 512<<20))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			files++
		default:
			return fmt.Errorf("unsupported entry %q in bundle (type %c)", h.Name, h.Typeflag)
		}
	}
	if files == 0 {
		return errors.New("empty bundle")
	}
	return nil
}
