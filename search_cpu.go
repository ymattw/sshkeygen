//go:build !darwin || !cgo

package main

import (
	"crypto"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/ssh"
)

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
	nextBatch(targets []target) (tested int, matched []*target, err error)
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
		return newP384Generator(rng, maxSuffixLen)
	case ssh.KeyAlgoMLDSA44Ed25519:
		return newMLDSA44Generator(rng, maxSuffixLen)
	default:
		return nil, fmt.Errorf("unsupported key type: %s", kt.sshAlgo)
	}
}

func runSearch(kt *keyType, targets []target, maxSuffixLen, numWorkers int, passphrase []byte) {
	log.Printf("Searching %d %s target(s) with %d CPU worker(s), case %ssensitive, private key will %s passphrase protected",
		len(targets), kt.sshAlgo, numWorkers,
		map[bool]string{true: "in", false: ""}[ignoreCase],
		map[bool]string{true: "be", false: "NOT be"}[len(passphrase) > 0])

	var (
		counter   atomic.Int64
		found     atomic.Int64
		remaining atomic.Int64
		wg        sync.WaitGroup
		start     = time.Now()
	)
	remaining.Store(int64(len(targets)))

	startProgressReporter(&counter, &found, start)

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
				tested, matched, err := gen.nextBatch(targets)
				if tested > 0 {
					counter.Add(int64(tested))
				}
				if err != nil {
					log.Printf("Error generating keys: %v", err)
					continue
				}
				if len(matched) > 0 {
					var claimed []*target
					for _, t := range matched {
						if t.found.CompareAndSwap(false, true) {
							claimed = append(claimed, t)
						}
					}
					if len(claimed) > 0 {
						pubKey, priv, err := gen.materialize()
						if err != nil {
							for _, t := range claimed {
								t.found.Store(false)
							}
							log.Printf("Failed to materialize key: %v", err)
							continue
						}
						if err := saveKeyPair(pubKey, priv, passphrase); err != nil {
							for _, t := range claimed {
								t.found.Store(false)
							}
							log.Printf("%v", err)
							continue
						}

						found.Add(1)
						remaining.Add(-int64(len(claimed)))

						if err := gen.onSaved(); err != nil {
							log.Printf("Failed to rotate worker key state: %v", err)
							return
						}
					}
				}
			}
		}()
	}

	wg.Wait()
}
