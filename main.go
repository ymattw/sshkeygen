package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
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

type chacha20Reader struct {
	cipher *chacha20.Cipher
}

func newChaCha20Reader() (io.Reader, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}

	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	cipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}

	return &chacha20Reader{cipher: cipher}, nil
}

func (r *chacha20Reader) Read(p []byte) (int, error) {
	clear(p)
	r.cipher.XORKeyStream(p, p)
	return len(p), nil
}

type keyGenerator interface {
	next() (tail string, err error)
	materialize() (pubKey string, priv crypto.PrivateKey, err error)
	onSaved() error
}

func newKeyGenerator(kt *keyType, maxSuffixLen int) (keyGenerator, error) {
	rng, err := newChaCha20Reader()
	if err != nil {
		return nil, err
	}
	switch kt.sshAlgo {
	case ssh.KeyAlgoECDSA384:
		return &p384Generator{rng: rng}, nil
	case ssh.KeyAlgoMLDSA44Ed25519:
		return newMLDSA44Generator(rng, maxSuffixLen)
	default:
		return nil, fmt.Errorf("unsupported key type: %s", kt.sshAlgo)
	}
}

type p384Generator struct {
	rng    io.Reader
	priv   *ecdsa.PrivateKey
	pubKey string
}

func (g *p384Generator) next() (string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), g.rng)
	if err != nil {
		return "", err
	}
	pubKey, err := publicKeyString(&priv.PublicKey)
	if err != nil {
		return "", err
	}
	g.priv = priv
	g.pubKey = pubKey
	return strings.TrimSuffix(pubKey, "=="), nil
}

func (g *p384Generator) materialize() (string, crypto.PrivateKey, error) {
	return g.pubKey, g.priv, nil
}

func (g *p384Generator) onSaved() error {
	return nil
}

// mldsa44Generator searches ssh-mldsa44-ed25519 keys. Because the 32-byte
// Ed25519 public key sits at the end of the 1371-byte wire blob (1371 % 3 == 0),
// suffixes up to 42 characters depend only on the Ed25519 half; the ML-DSA-44
// seed is rotated whenever a matched key pair is saved so no component key is
// ever reused across saved keys.
type mldsa44Generator struct {
	rng        io.Reader
	mldsaSeed  [mldsa.PrivateKeySize]byte
	edSeed     [ed25519.SeedSize]byte
	blob       []byte
	encodeFrom int
	b64Buf     []byte
}

func newMLDSA44Generator(rng io.Reader, maxSuffixLen int) (*mldsa44Generator, error) {
	g := &mldsa44Generator{rng: rng}
	if err := g.rotateMLDSA(); err != nil {
		return nil, err
	}
	tailBytes := ((maxSuffixLen + 3) / 4) * 3
	g.encodeFrom = len(g.blob) - tailBytes
	g.b64Buf = make([]byte, base64.StdEncoding.EncodedLen(tailBytes))
	return g, nil
}

func (g *mldsa44Generator) rotateMLDSA() error {
	if _, err := io.ReadFull(g.rng, g.mldsaSeed[:]); err != nil {
		return err
	}
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), g.mldsaSeed[:])
	if err != nil {
		return err
	}
	rawPub := make([]byte, mldsa.MLDSA44().PublicKeySize()+ed25519.PublicKeySize)
	copy(rawPub, mk.PublicKey().Bytes())
	g.blob = ssh.Marshal(struct {
		Name     string
		KeyBytes []byte
	}{ssh.KeyAlgoMLDSA44Ed25519, rawPub})
	return nil
}

func (g *mldsa44Generator) next() (string, error) {
	if _, err := io.ReadFull(g.rng, g.edSeed[:]); err != nil {
		return "", err
	}
	ek := ed25519.NewKeyFromSeed(g.edSeed[:])
	copy(g.blob[len(g.blob)-ed25519.PublicKeySize:], ek[ed25519.SeedSize:])
	base64.StdEncoding.Encode(g.b64Buf, g.blob[g.encodeFrom:])
	return string(g.b64Buf), nil
}

func (g *mldsa44Generator) materialize() (string, crypto.PrivateKey, error) {
	var seed [mldsa.PrivateKeySize + ed25519.SeedSize]byte
	copy(seed[:], g.mldsaSeed[:])
	copy(seed[mldsa.PrivateKeySize:], g.edSeed[:])
	priv, err := ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519, seed[:])
	if err != nil {
		return "", nil, err
	}
	pubKey, err := publicKeyString(priv.Public())
	if err != nil {
		return "", nil, err
	}
	return pubKey, priv, nil
}

func (g *mldsa44Generator) onSaved() error {
	return g.rotateMLDSA()
}

func main() {
	flag.BoolVar(&ignoreCase, "i", false, "Ignore case (search all valid case combinations of each suffix)")
	flag.IntVar(&numWorkers, "n", 1, "Use `N` workers")
	flag.StringVar(&keyTypeFlag, "t", "p384", "Key `type`: p384 (ecdsa-sha2-nistp384) or mldsa44 (ssh-mldsa44-ed25519)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <suffix>...\n\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprint(os.Stderr, "\nKey types and aliases:\n")
		for _, kt := range keyTypes {
			fmt.Fprintf(os.Stderr, "  %-8s %s (aliases: %s)\n",
				kt.name, kt.sshAlgo, strings.Join(kt.aliases[1:], ", "))
		}
		fmt.Fprint(os.Stderr, "\nNote: ECDSA P384 (ecdsa-sha2-nistp384) public keys end with \"==\", and the last\n"+
			"base64 character before \"==\" must be A, Q, g, or w (case-insensitive with -i).\n"+
			"ssh-mldsa44-ed25519 public keys have no \"=\" padding or last-character constraint.\n"+
			"Do not include trailing \"=\" in suffixes.\n")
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
	log.Printf("Searching %d %s target(s) with %d worker(s), case %ssensitive, private key will %s passphrase protected",
		len(targets), kt.sshAlgo, numWorkers, map[bool]string{true: "in", false: ""}[ignoreCase],
		map[bool]string{true: "be", false: "NOT be"}[len(passphrase) > 0])

	var (
		counter   int64
		found     int64
		remaining atomic.Int64
		wg        sync.WaitGroup
		start     = time.Now()
	)
	remaining.Store(int64(len(targets)))

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			gen, err := newKeyGenerator(kt, maxSuffixLen)
			if err != nil {
				log.Printf("Failed to initialize worker: %v", err)
				return
			}

			for remaining.Load() > 0 {
				tail, err := gen.next()
				if err != nil {
					log.Printf("Error generating keys: %v", err)
					continue
				}
				atomic.AddInt64(&counter, 1)

				matched := matchTargets(tail, targets)
				if len(matched) == 0 {
					continue
				}

				var claimed []*target
				for _, t := range matched {
					if t.found.CompareAndSwap(false, true) {
						claimed = append(claimed, t)
					}
				}
				if len(claimed) == 0 {
					continue
				}

				pubKey, priv, err := gen.materialize()
				if err != nil {
					for _, t := range claimed {
						t.found.Store(false)
					}
					log.Printf("Failed to materialize key: %v", err)
					continue
				}
				privKey, err := privateKeyPEM(priv, passphrase)
				if err != nil {
					for _, t := range claimed {
						t.found.Store(false)
					}
					log.Printf("Failed to marshal private key: %v", err)
					continue
				}

				keyFile := fmt.Sprintf("%d.key", time.Now().UnixNano())
				pubFile := keyFile + ".pub"

				if err := os.WriteFile(keyFile, privKey, 0600); err != nil {
					for _, t := range claimed {
						t.found.Store(false)
					}
					log.Printf("Failed to write private key: %v", err)
					continue
				}
				if err := os.WriteFile(pubFile, []byte(pubKey+"\n"), 0644); err != nil {
					for _, t := range claimed {
						t.found.Store(false)
					}
					log.Printf("Failed to write public key: %v", err)
					continue
				}

				atomic.AddInt64(&found, 1)
				remaining.Add(-int64(len(claimed)))
				// Clear the current line and move cursor back to the start
				log.Printf("\r\x1b[KFound %s -> %s*", pubKey, keyFile)

				if err := gen.onSaved(); err != nil {
					log.Printf("Failed to rotate worker key state: %v", err)
					return
				}
			}
		}()
	}

	// Report progress every 10 seconds
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		for range ticker.C {
			elapsed := time.Since(start)
			count := atomic.LoadInt64(&counter)
			hits := atomic.LoadInt64(&found)
			// Clear the current line and move cursor back to the start
			fmt.Printf("\r\x1b[KSearched %.1fM key pairs in %s (%.fK pairs/sec), hit %d",
				float64(count)/1_000_000, elapsed.Round(time.Second), float64(count)/1000/elapsed.Seconds(), hits)
		}
	}()

	wg.Wait()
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
