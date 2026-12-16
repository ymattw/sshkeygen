package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

var (
	ignoreCase bool
	numWorkers int
)

// Per-worker random source
type worker struct {
	rng io.Reader
}

type target struct {
	suffix string
	found  atomic.Bool
}

func newWorker() (*worker, error) {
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

	return &worker{
		rng: &chacha20Reader{cipher: cipher},
	}, nil
}

type chacha20Reader struct {
	cipher *chacha20.Cipher
}

func (r *chacha20Reader) Read(p []byte) (int, error) {
	// Generate keystream by XORing with zero-filled buffer
	zeros := make([]byte, len(p))
	r.cipher.XORKeyStream(p, zeros)
	return len(p), nil
}

func main() {
	flag.BoolVar(&ignoreCase, "i", false, "Ignore case (search all valid case combinations of each suffix)")
	flag.IntVar(&numWorkers, "n", 1, "Use `N` workers")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <suffix>...\n\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprint(os.Stderr, "\nNote: ECDSA P384 (ecdsa-sha2-nistp384) public keys end with \"==\", and the last\n"+
			"base64 character before \"==\" must be A, Q, g, or w (case-insensitive with -i).\n"+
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

	var expanded []string
	for _, suffix := range suffixes {
		s, ok := expandSuffix(suffix, ignoreCase)
		if !ok {
			log.Fatalf("Invalid suffix %q: must be non-empty, without trailing \"=\", ending with A, Q, g, or w", suffix)
		}
		expanded = append(expanded, s...)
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
	log.Printf("Searching %d target(s) with %d worker(s), case %ssensitive, private key will %s passphrase protected",
		len(targets), numWorkers, map[bool]string{true: "in", false: ""}[ignoreCase],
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

			w, err := newWorker()
			if err != nil {
				log.Printf("Failed to initialize worker: %v", err)
				return
			}

			for remaining.Load() > 0 {
				priv, err := ecdsa.GenerateKey(elliptic.P384(), w.rng)
				if err != nil {
					log.Printf("Error generating keys: %v", err)
					continue
				}
				atomic.AddInt64(&counter, 1)

				pubKey := publicKeyString(&priv.PublicKey)
				matched := matchTargets(pubKey, targets)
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

				privKey := privateKeyPEM(priv, passphrase)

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

func publicKeyString(pub *ecdsa.PublicKey) string {
	sshPubKey, _ := ssh.NewPublicKey(pub)
	return fmt.Sprintf("%s %s", sshPubKey.Type(), base64.StdEncoding.EncodeToString(sshPubKey.Marshal()))
}

func privateKeyPEM(priv *ecdsa.PrivateKey, passphrase []byte) []byte {
	var block *pem.Block
	if len(passphrase) > 0 {
		block, _ = ssh.MarshalPrivateKeyWithPassphrase(priv, "" /*comment*/, passphrase)
	} else {
		block, _ = ssh.MarshalPrivateKey(priv, "" /*comment*/)
	}
	return pem.EncodeToMemory(block)
}

func expandSuffix(suffix string, ignoreCase bool) ([]string, bool) {
	if suffix == "" || strings.HasSuffix(suffix, "=") {
		return nil, false
	}
	last := suffix[len(suffix)-1]
	validLast := map[byte]byte{
		'A': 'A', 'a': 'A', 'Q': 'Q', 'q': 'Q',
		'g': 'g', 'G': 'g', 'w': 'w', 'W': 'w',
	}[last]
	if validLast == 0 || (!ignoreCase && validLast != last) {
		return nil, false
	}
	if !ignoreCase {
		return []string{suffix}, true
	}

	out := []string{""}
	for i, c := range []byte(suffix) {
		choices := []string{string(c)}
		if i == len(suffix)-1 {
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
	trimmed := strings.TrimSuffix(s, "==")
	var matched []*target
	for i := range targets {
		if !targets[i].found.Load() && strings.HasSuffix(trimmed, targets[i].suffix) {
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

	fd := int(tty.Fd())
	if state, err := term.GetState(fd); err == nil {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		defer func() { signal.Stop(sigCh); close(sigCh) }()
		go func() {
			if _, ok := <-sigCh; ok {
				term.Restore(fd, state)
				fmt.Fprintln(tty)
				os.Exit(1)
			}
		}()
	}

	prompts := [2]string{"Enter passphrase: ", "Confirm passphrase: "}
	var pass [2][]byte
	for i, prompt := range prompts {
		fmt.Fprint(tty, prompt)
		pass[i], err = term.ReadPassword(fd)
		fmt.Fprintln(tty)
		if err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(pass[0], pass[1]) {
		return nil, fmt.Errorf("passphrases do not match")
	}
	return pass[0], nil
}
