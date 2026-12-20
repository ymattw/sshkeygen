package main

import (
	"crypto"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

var (
	ignoreCase  bool
	numWorkers  int
	keyTypeFlag string
)

type keyType struct {
	name            string
	sshAlgo         string
	aliases         []string
	constrainedLast bool
	maxSuffixLen    int
}

var keyTypes = []keyType{
	{
		name:            "p384",
		sshAlgo:         ssh.KeyAlgoECDSA384,
		aliases:         []string{"p384", "nistp384", "ecdsa-p384", ssh.KeyAlgoECDSA384},
		constrainedLast: true,
		maxSuffixLen:    62,
	},
	{
		name:            "mldsa44",
		sshAlgo:         ssh.KeyAlgoMLDSA44Ed25519,
		aliases:         []string{"mldsa44", "ml-dsa-44", "mldsa44-ed25519", ssh.KeyAlgoMLDSA44Ed25519},
		constrainedLast: false,
		maxSuffixLen:    42,
	},
}

func parseKeyType(s string) (*keyType, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	for i := range keyTypes {
		if slices.Contains(keyTypes[i].aliases, s) {
			return &keyTypes[i], true
		}
	}
	return nil, false
}

type target struct {
	suffix string
	found  atomic.Bool
}

func main() {
	flag.StringVar(&keyTypeFlag, "t", "p384", "Key `type`: p384 (ecdsa-sha2-nistp384) or mldsa44 (ssh-mldsa44-ed25519)")
	flag.BoolVar(&ignoreCase, "i", false, "Ignore case (search all valid case combinations of each suffix)")
	flag.IntVar(&numWorkers, "n", max(1, runtime.NumCPU()/2), "Use `N` CPU workers (ignored on macOS Metal)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <suffix>...\n\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprint(os.Stderr, "\nKey types and aliases:\n")
		for _, kt := range keyTypes {
			fmt.Fprintf(os.Stderr, "  %-8s %s (aliases: %s)\n",
				kt.name, kt.sshAlgo, strings.Join(kt.aliases[1:], ", "))
		}
		fmt.Fprint(os.Stderr, "\nNote: For p384 (ecdsa-sha2-nistp384), suffixes must end with A, Q, g, or w\n"+
			"(case-insensitive with -i) and be at most 62 characters; trailing \"==\" does not count.\n"+
			"For mldsa44 (ssh-mldsa44-ed25519), suffixes have no last-character constraint\n"+
			"and may be up to 42 characters.\n")
	}
	flag.Parse()
	log.SetFlags(0)

	suffixes := flag.Args()
	if len(suffixes) == 0 {
		flag.Usage()
		os.Exit(1)
	}
	if numWorkers < 1 {
		log.Fatal("Number of workers must be at least 1")
	}
	kt, ok := parseKeyType(keyTypeFlag)
	if !ok {
		log.Fatalf("Unsupported key type %q (supported: p384, mldsa44)", keyTypeFlag)
	}

	var expanded []string
	maxSuffixLen := 0
	for _, suffix := range suffixes {
		if kt.maxSuffixLen > 0 && len(suffix) > kt.maxSuffixLen {
			log.Fatalf("Invalid suffix %q: length %d exceeds maximum %d for %s",
				suffix, len(suffix), kt.maxSuffixLen, kt.sshAlgo)
		}
		s, ok := expandSuffix(suffix, ignoreCase, kt.constrainedLast)
		if !ok {
			if kt.constrainedLast {
				log.Fatalf("Invalid suffix %q: must be non-empty base64 without trailing \"=\", ending with A, Q, g, or w", suffix)
			}
			log.Fatalf("Invalid suffix %q: must be non-empty base64 without trailing \"=\"", suffix)
		}
		expanded = append(expanded, s...)
		maxSuffixLen = max(maxSuffixLen, len(suffix))
	}
	slices.Sort(expanded)
	expanded = slices.Compact(expanded)
	targets := make([]target, len(expanded))
	for i, s := range expanded {
		targets[i].suffix = s
	}

	passphrase, err := readPassphrase()
	if err != nil {
		log.Fatalf("Failed to read passphrase: %v", err)
	}

	runSearch(kt, targets, maxSuffixLen, numWorkers, passphrase)
}

func formatCount(n float64) string {
	units := []string{"", "K", "M", "B", "T", "Q"}
	i := 0
	for n >= 1000 && i < len(units)-1 {
		n /= 1000
		i++
	}
	if i == 0 {
		if n < 999.5 {
			return fmt.Sprintf("%.0f", n)
		}
		n /= 1000
		i++
	}
	if n >= 999.995 && i < len(units)-1 {
		n /= 1000
		i++
	}
	return fmt.Sprintf("%.2f %s", n, units[i])
}

func startProgressReporter(counter, found *atomic.Int64, start time.Time) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		for range ticker.C {
			now := time.Now()
			count := counter.Load()
			hits := found.Load()
			avgRate := float64(count) / now.Sub(start).Seconds()
			// Clear the current line and move cursor back to the start
			fmt.Printf("\r\x1b[KSearched %s key pairs in %s (%s/s avg), hit %d",
				formatCount(float64(count)),
				now.Sub(start).Round(time.Second),
				formatCount(avgRate), hits)
		}
	}()
}

func saveKeyPair(pubKey string, priv crypto.PrivateKey, passphrase []byte) error {
	privKey, err := privateKeyPEM(priv, passphrase)
	if err != nil {
		return fmt.Errorf("failed to marshal private key: %w", err)
	}

	keyFile := fmt.Sprintf("%d.key", time.Now().UnixNano())
	pubFile := keyFile + ".pub"

	if err := os.WriteFile(keyFile, privKey, 0600); err != nil {
		return fmt.Errorf("failed to write private key: %w", err)
	}
	if err := os.WriteFile(pubFile, []byte(pubKey+"\n"), 0644); err != nil {
		return fmt.Errorf("failed to write public key: %w", err)
	}

	// Clear the current line and move cursor back to the start
	log.Printf("\r\x1b[KFound %s -> %s*", pubKey, keyFile)
	return nil
}

func publicKeyString(pub crypto.PublicKey) (string, error) {
	sshPubKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s", sshPubKey.Type(), base64.StdEncoding.EncodeToString(sshPubKey.Marshal())), nil
}

func privateKeyPEM(priv crypto.PrivateKey, passphrase []byte) ([]byte, error) {
	var (
		block *pem.Block
		err   error
	)
	if len(passphrase) > 0 {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "" /*comment*/, passphrase)
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "" /*comment*/)
	}
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}

func isBase64Char(c byte) bool {
	return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') ||
		('0' <= c && c <= '9') || c == '+' || c == '/'
}

func expandSuffix(suffix string, ignoreCase, constrainedLast bool) ([]string, bool) {
	if suffix == "" {
		return nil, false
	}
	for i := 0; i < len(suffix); i++ {
		if !isBase64Char(suffix[i]) {
			return nil, false
		}
	}

	var validLast byte
	if constrainedLast {
		last := suffix[len(suffix)-1]
		validLast = map[byte]byte{
			'A': 'A', 'a': 'A', 'Q': 'Q', 'q': 'Q',
			'g': 'g', 'G': 'g', 'w': 'w', 'W': 'w',
		}[last]
		if validLast == 0 || (!ignoreCase && validLast != last) {
			return nil, false
		}
	}
	if !ignoreCase {
		return []string{suffix}, true
	}

	out := []string{""}
	for i, c := range []byte(suffix) {
		choices := []string{string(c)}
		if constrainedLast && i == len(suffix)-1 {
			choices = []string{string(validLast)}
		} else if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') {
			choices = []string{strings.ToLower(string(c)), strings.ToUpper(string(c))}
		}
		next := make([]string, 0, len(out)*len(choices))
		for _, s := range out {
			for _, ch := range choices {
				next = append(next, s+ch)
			}
		}
		out = next
	}
	return out, true
}

func matchTargets(s string, targets []target) []*target {
	var matched []*target
	for i := range targets {
		if !targets[i].found.Load() && strings.HasSuffix(s, targets[i].suffix) {
			matched = append(matched, &targets[i])
		}
	}
	return matched
}

func readPassphrase() ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()

	state, err := term.MakeRaw(int(tty.Fd()))
	if err != nil {
		return nil, err
	}
	defer term.Restore(int(tty.Fd()), state)

	t := term.NewTerminal(tty, "")
	var pass [2]string
	for i, prompt := range [2]string{"Enter passphrase: ", "Confirm passphrase: "} {
		if pass[i], err = t.ReadPassword(prompt); err != nil && err != term.ErrPasteIndicator {
			fmt.Fprint(tty, "\r\n")
			return nil, err
		}
	}
	if pass[0] != pass[1] {
		return nil, fmt.Errorf("passphrases do not match")
	}
	return []byte(pass[0]), nil
}
