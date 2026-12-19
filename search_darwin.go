//go:build darwin && cgo

package main

/*
#cgo darwin CFLAGS: -fobjc-arc
#cgo darwin LDFLAGS: -framework Metal -framework Foundation -framework IOKit
#include <stdlib.h>
#include "metal_darwin.h"
*/
import "C"

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"fmt"
	"log"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
)

//go:embed p384.metal
var p384MetalSrc string

//go:embed ed25519.metal
var ed25519MetalSrc string

const (
	metalMaxHits   = 64
	metalP384TG    = 64
	metalP384Steps = 64
	metalEdTG      = 256
	metalEdSteps   = 8
)

func alignThreads(n, tg int) int {
	n = max(tg, min(65536, n))
	return ((n + tg - 1) / tg) * tg
}

type metalTargetEntry struct {
	Len    uint32
	Active uint32
	Bytes  [64]byte
}

type metalP384Fe [12]uint32

type metalP384State struct {
	X, Y, Z metalP384Fe
}

type metalP384Params struct {
	NumThreads   uint32
	Steps        uint32
	TailBytes    uint32
	B64Len       uint32
	NumTargets   uint32
	MaxHits      uint32
	Pad          [2]uint32
	LastByteMask [8]uint32
	GxMont       metalP384Fe
	GyMont       metalP384Fe
}

type metalP384Hit struct {
	Tid       uint32
	Step      uint32
	TargetIdx uint32
	Pad       uint32
}

type metalP384HitBuf struct {
	Count uint32
	Pad   [3]uint32
	Hits  [metalMaxHits]metalP384Hit
}

type metalEdFe [8]uint32

type metalEdAffineNiels struct {
	YPlusX  metalEdFe
	YMinusX metalEdFe
	T2d     metalEdFe
}

type metalEdParams struct {
	NumThreads    uint32
	Steps         uint32
	TailBytes     uint32
	B64Len        uint32
	NumTargets    uint32
	MaxHits       uint32
	MLDSALastByte uint32
	Pad           uint32
	LastByteMask  [8]uint32
	YLast7Mask    [4]uint32
}

type metalEdHit struct {
	Seed      [32]byte
	TargetIdx uint32
	Pad       [3]uint32
}

type metalEdHitBuf struct {
	Count uint32
	Pad   [3]uint32
	Hits  [metalMaxHits]metalEdHit
}

var b64DecodeVal = func() [256]byte {
	var m [256]byte
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(alpha); i++ {
		m[alpha[i]] = byte(i)
	}
	return m
}()

func buildTargetEntries(targets []target) []metalTargetEntry {
	entries := make([]metalTargetEntry, len(targets))
	for i := range targets {
		entries[i].Len = uint32(len(targets[i].suffix))
		if !targets[i].found.Load() {
			entries[i].Active = 1
		}
		copy(entries[i].Bytes[:], targets[i].suffix)
	}
	return entries
}

func buildP384Mask(targets []target) [8]uint32 {
	var mask [8]uint32
	for i := range targets {
		if targets[i].found.Load() {
			continue
		}
		s := targets[i].suffix
		n := len(s)
		if n == 1 {
			lo2 := b64DecodeVal[s[0]] >> 4
			for hi6 := byte(0); hi6 < 64; hi6++ {
				b := (hi6 << 2) | lo2
				mask[b>>5] |= 1 << (b & 31)
			}
		} else {
			vPrev := b64DecodeVal[s[n-2]]
			vLast := b64DecodeVal[s[n-1]]
			b := (vPrev << 2) | (vLast >> 4)
			mask[b>>5] |= 1 << (b & 31)
		}
	}
	return mask
}

func buildEd25519Masks(targets []target) ([8]uint32, [4]uint32) {
	var mask [8]uint32
	for i := range targets {
		if targets[i].found.Load() {
			continue
		}
		s := targets[i].suffix
		n := len(s)
		if n == 1 {
			vLast := b64DecodeVal[s[0]]
			for hi2 := byte(0); hi2 < 4; hi2++ {
				b := (hi2 << 6) | vLast
				mask[b>>5] |= 1 << (b & 31)
			}
		} else {
			vPrev := b64DecodeVal[s[n-2]]
			vLast := b64DecodeVal[s[n-1]]
			b := ((vPrev & 3) << 6) | vLast
			mask[b>>5] |= 1 << (b & 31)
		}
	}
	var y7 [4]uint32
	for i := 0; i < 4; i++ {
		y7[i] = mask[i] | mask[i+4]
	}
	return mask, y7
}

func bigToP384Fe(v *big.Int) metalP384Fe {
	var b [48]byte
	v.FillBytes(b[:])
	var out metalP384Fe
	for i := 0; i < 12; i++ {
		off := 44 - i*4
		out[i] = binary.BigEndian.Uint32(b[off : off+4])
	}
	return out
}

func bigToP384Mont(v, p, rModP *big.Int) metalP384Fe {
	m := new(big.Int).Mul(v, rModP)
	m.Mod(m, p)
	return bigToP384Fe(m)
}

func bigToEdFe(v *big.Int) metalEdFe {
	var b [32]byte
	be := v.Bytes()
	for i := range be {
		b[len(be)-1-i] = be[i]
	}
	var out metalEdFe
	for i := 0; i < 8; i++ {
		out[i] = binary.LittleEndian.Uint32(b[i*4 : i*4+4])
	}
	return out
}

func buildEd25519Radix256Table() []metalEdAffineNiels {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	num := new(big.Int).Mod(big.NewInt(-121665), p)
	den := new(big.Int).ModInverse(big.NewInt(121666), p)
	d := new(big.Int).Mod(new(big.Int).Mul(num, den), p)
	d2 := new(big.Int).Mod(new(big.Int).Lsh(d, 1), p)

	by := new(big.Int).Mod(new(big.Int).Mul(big.NewInt(4), new(big.Int).ModInverse(big.NewInt(5), p)), p)
	bx, _ := new(big.Int).SetString("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a", 16)

	addAffine := func(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
		x1y2 := new(big.Int).Mod(new(big.Int).Mul(x1, y2), p)
		y1x2 := new(big.Int).Mod(new(big.Int).Mul(y1, x2), p)
		y1y2 := new(big.Int).Mod(new(big.Int).Mul(y1, y2), p)
		x1x2 := new(big.Int).Mod(new(big.Int).Mul(x1, x2), p)
		t := new(big.Int).Mod(new(big.Int).Mul(d, new(big.Int).Mul(x1x2, y1y2)), p)

		xNum := new(big.Int).Mod(new(big.Int).Add(x1y2, y1x2), p)
		xDen := new(big.Int).Mod(new(big.Int).Add(big.NewInt(1), t), p)
		yNum := new(big.Int).Mod(new(big.Int).Add(y1y2, x1x2), p)
		yDen := new(big.Int).Mod(new(big.Int).Sub(big.NewInt(1), t), p)

		x3 := new(big.Int).Mod(new(big.Int).Mul(xNum, new(big.Int).ModInverse(xDen, p)), p)
		y3 := new(big.Int).Mod(new(big.Int).Mul(yNum, new(big.Int).ModInverse(yDen, p)), p)
		return x3, y3
	}

	table := make([]metalEdAffineNiels, 32*128)
	curX, curY := bx, by
	for i := 0; i < 32; i++ {
		ax, ay := curX, curY
		for k := 0; k < 128; k++ {
			yp := new(big.Int).Mod(new(big.Int).Add(ay, ax), p)
			ym := new(big.Int).Mod(new(big.Int).Sub(ay, ax), p)
			t2d := new(big.Int).Mod(new(big.Int).Mul(d2, new(big.Int).Mul(ax, ay)), p)
			table[i*128+k] = metalEdAffineNiels{
				YPlusX:  bigToEdFe(yp),
				YMinusX: bigToEdFe(ym),
				T2d:     bigToEdFe(t2d),
			}
			if k < 127 {
				ax, ay = addAffine(ax, ay, curX, curY)
			}
		}
		// 256 * cur = 2 * (128 * cur)
		curX, curY = addAffine(ax, ay, ax, ay)
	}
	return table
}

func initMetalContext() (*C.metal_ctx_t, string, int, error) {
	cP384 := C.CString(p384MetalSrc)
	defer C.free(unsafe.Pointer(cP384))
	cEd := C.CString(ed25519MetalSrc)
	defer C.free(unsafe.Pointer(cEd))

	var devName [128]C.char
	var errBuf [512]C.char
	var gpuCores C.int

	ctx := C.metal_init(cP384, cEd, &devName[0], C.size_t(len(devName)), &gpuCores, &errBuf[0], C.size_t(len(errBuf)))
	if ctx == nil {
		return nil, "", 0, fmt.Errorf("%s", C.GoString(&errBuf[0]))
	}
	cores := int(gpuCores)
	if cores <= 0 {
		cores = runtime.NumCPU()
	}
	return ctx, C.GoString(&devName[0]), cores, nil
}

func runSearch(kt *keyType, targets []target, maxSuffixLen, _ int, passphrase []byte) {
	ctx, devName, gpuCores, err := initMetalContext()
	if err != nil {
		log.Fatalf("Failed to initialize Metal: %v", err)
	}
	defer C.metal_destroy(ctx)

	switch kt.sshAlgo {
	case ssh.KeyAlgoECDSA384:
		runMetalP384(ctx, devName, gpuCores, targets, maxSuffixLen, passphrase)
	case ssh.KeyAlgoMLDSA44Ed25519:
		runMetalMLDSA44(ctx, devName, gpuCores, targets, maxSuffixLen, passphrase)
	default:
		log.Fatalf("Unsupported key type: %s", kt.sshAlgo)
	}
}

func randomP384Scalar(n *big.Int) *big.Int {
	var buf [48]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			log.Fatalf("Failed to read random scalar: %v", err)
		}
		d := new(big.Int).SetBytes(buf[:])
		if d.Sign() > 0 && d.Cmp(n) < 0 {
			return d
		}
	}
}

func runMetalP384(ctx *C.metal_ctx_t, devName string, gpuCores int, targets []target, maxSuffixLen int, passphrase []byte) {
	curve := elliptic.P384()
	params := curve.Params()
	p := params.P
	n := params.N
	rModP := new(big.Int).Mod(new(big.Int).Lsh(big.NewInt(1), 384), p)
	oneMont := bigToP384Fe(rModP)
	gxMont := bigToP384Mont(params.Gx, p, rModP)
	gyMont := bigToP384Mont(params.Gy, p, rModP)

	extraGroups := (max(0, maxSuffixLen-2) + 3) / 4
	tailBytes := 1 + 3*extraGroups
	b64Len := 2 + 4*extraGroups

	// Keep each batch small (~5-6 ms) so macOS WindowServer can preempt between dispatches.
	numThreads := alignThreads(gpuCores*256, metalP384TG)
	steps := metalP384Steps

	paramsBuf := C.metal_alloc_buf(ctx, C.size_t(unsafe.Sizeof(metalP384Params{})))
	defer C.metal_free_buf(paramsBuf)
	targetsBuf := C.metal_alloc_buf(ctx, C.size_t(len(targets))*C.size_t(unsafe.Sizeof(metalTargetEntry{})))
	defer C.metal_free_buf(targetsBuf)
	statesBuf := C.metal_alloc_buf(ctx, C.size_t(numThreads)*C.size_t(unsafe.Sizeof(metalP384State{})))
	defer C.metal_free_buf(statesBuf)
	scratchBuf := C.metal_alloc_buf(ctx, C.size_t(3*steps*numThreads)*C.size_t(unsafe.Sizeof(metalP384Fe{})))
	defer C.metal_free_buf(scratchBuf)
	hitBuf := C.metal_alloc_buf(ctx, C.size_t(unsafe.Sizeof(metalP384HitBuf{})))
	defer C.metal_free_buf(hitBuf)

	if paramsBuf == nil || targetsBuf == nil || statesBuf == nil || scratchBuf == nil || hitBuf == nil {
		log.Fatal("Failed to allocate Metal buffers")
	}

	pParams := (*metalP384Params)(C.metal_buf_ptr(paramsBuf))
	pTargets := unsafe.Slice((*metalTargetEntry)(C.metal_buf_ptr(targetsBuf)), len(targets))
	pStates := unsafe.Slice((*metalP384State)(C.metal_buf_ptr(statesBuf)), numThreads)
	pHits := (*metalP384HitBuf)(C.metal_buf_ptr(hitBuf))

	// Initialize per-thread random starting scalars and Jacobian points in parallel on CPU.
	baseScalars := make([]*big.Int, numThreads)
	baseOffsets := make([]uint64, numThreads)
	var totalSteps uint64
	var initWG sync.WaitGroup
	initWorkers := runtime.NumCPU()
	chunk := (numThreads + initWorkers - 1) / initWorkers
	for w := 0; w < initWorkers; w++ {
		lo := w * chunk
		hi := min(numThreads, lo+chunk)
		if lo >= hi {
			continue
		}
		initWG.Add(1)
		go func(lo, hi int) {
			defer initWG.Done()
			for tid := lo; tid < hi; tid++ {
				d := randomP384Scalar(n)
				x, y := curve.ScalarBaseMult(d.Bytes())
				baseScalars[tid] = d
				pStates[tid] = metalP384State{
					X: bigToP384Mont(x, p, rModP),
					Y: bigToP384Mont(y, p, rModP),
					Z: oneMont,
				}
			}
		}(lo, hi)
	}
	initWG.Wait()

	log.Printf("Searching %d %s target(s) on Metal (%s, %d GPU cores, %dx%d/batch), case %ssensitive, private key will %s passphrase protected",
		len(targets), ssh.KeyAlgoECDSA384, devName, gpuCores, numThreads, steps,
		map[bool]string{true: "in", false: ""}[ignoreCase],
		map[bool]string{true: "be", false: "NOT be"}[len(passphrase) > 0])

	copy(pTargets, buildTargetEntries(targets))
	*pParams = metalP384Params{
		NumThreads:   uint32(numThreads),
		Steps:        uint32(steps),
		TailBytes:    uint32(tailBytes),
		B64Len:       uint32(b64Len),
		NumTargets:   uint32(len(targets)),
		MaxHits:      metalMaxHits,
		LastByteMask: buildP384Mask(targets),
		GxMont:       gxMont,
		GyMont:       gyMont,
	}

	var errBuf [512]C.char
	bufs := [5]*C.metal_buf_t{paramsBuf, targetsBuf, statesBuf, scratchBuf, hitBuf}
	var counter, found atomic.Int64
	remaining := len(targets)
	start := time.Now()
	startProgressReporter(&counter, &found, start)

	for remaining > 0 {
		pHits.Count = 0
		if C.metal_dispatch(ctx, C.METAL_KERNEL_P384, &bufs[0], 5,
			C.uint32_t(numThreads), metalP384TG, &errBuf[0], C.size_t(len(errBuf))) != 0 {
			log.Fatalf("Metal dispatch error: %s", C.GoString(&errBuf[0]))
		}
		counter.Add(int64(numThreads * steps))

		hitCount := int(min(pHits.Count, metalMaxHits))
		var reseeded map[uint32]bool
		if hitCount > 0 {
			// Group hits by (tid, step) so a single key matching multiple targets is saved once.
			type keyID struct{ tid, step uint32 }
			grouped := make(map[keyID][]int)
			var order []keyID
			for i := 0; i < hitCount; i++ {
				h := pHits.Hits[i]
				if int(h.Tid) >= numThreads || int(h.TargetIdx) >= len(targets) {
					continue
				}
				k := keyID{h.Tid, h.Step}
				if _, ok := grouped[k]; !ok {
					order = append(order, k)
				}
				grouped[k] = append(grouped[k], int(h.TargetIdx))
			}

			reseeded = make(map[uint32]bool)
			for _, k := range order {
				var claimed []int
				for _, ti := range grouped[k] {
					if targets[ti].found.CompareAndSwap(false, true) {
						claimed = append(claimed, ti)
					}
				}
				if len(claimed) == 0 {
					continue
				}

				delta := (totalSteps - baseOffsets[k.tid]) + uint64(k.step)
				hitD := new(big.Int).Add(baseScalars[k.tid], new(big.Int).SetUint64(delta))
				hitD.Mod(hitD, n)
				x, y := curve.ScalarBaseMult(hitD.Bytes())
				priv := &ecdsa.PrivateKey{
					PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
					D:         hitD,
				}
				pubKey, err := publicKeyString(&priv.PublicKey)
				if err != nil {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("Failed to encode public key: %v", err)
					continue
				}
				trimmed := strings.TrimSuffix(pubKey, "==")
				valid := true
				for _, ti := range claimed {
					if !strings.HasSuffix(trimmed, targets[ti].suffix) {
						valid = false
						break
					}
				}
				if !valid {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("Warning: GPU candidate suffix mismatch for tid=%d step=%d", k.tid, k.step)
					continue
				}
				if err := saveKeyPair(pubKey, priv, passphrase); err != nil {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("%v", err)
					continue
				}

				found.Add(1)
				remaining -= len(claimed)
				for _, ti := range claimed {
					pTargets[ti].Active = 0
				}
				reseeded[k.tid] = true
			}
		}

		totalSteps += uint64(steps)
		if len(reseeded) > 0 {
			for tid := range reseeded {
				d := randomP384Scalar(n)
				x, y := curve.ScalarBaseMult(d.Bytes())
				baseScalars[tid] = d
				baseOffsets[tid] = totalSteps
				pStates[tid] = metalP384State{
					X: bigToP384Mont(x, p, rModP),
					Y: bigToP384Mont(y, p, rModP),
					Z: oneMont,
				}
			}
			pParams.LastByteMask = buildP384Mask(targets)
		}
	}
}

func runMetalMLDSA44(ctx *C.metal_ctx_t, devName string, gpuCores int, targets []target, maxSuffixLen int, passphrase []byte) {
	tailBytes := ((maxSuffixLen + 3) / 4) * 3
	b64Len := (tailBytes / 3) * 4

	// Keep each batch small (~5-6 ms) and aligned to GPU core waves.
	numThreads := alignThreads(gpuCores*512, metalEdTG)
	steps := metalEdSteps

	table := buildEd25519Radix256Table()

	paramsBuf := C.metal_alloc_buf(ctx, C.size_t(unsafe.Sizeof(metalEdParams{})))
	defer C.metal_free_buf(paramsBuf)
	targetsBuf := C.metal_alloc_buf(ctx, C.size_t(len(targets))*C.size_t(unsafe.Sizeof(metalTargetEntry{})))
	defer C.metal_free_buf(targetsBuf)
	tableBuf := C.metal_alloc_buf(ctx, C.size_t(len(table))*C.size_t(unsafe.Sizeof(metalEdAffineNiels{})))
	defer C.metal_free_buf(tableBuf)
	seedsBuf := C.metal_alloc_buf(ctx, C.size_t(numThreads)*32)
	defer C.metal_free_buf(seedsBuf)
	scratchBuf := C.metal_alloc_buf(ctx, C.size_t(4*steps*numThreads)*C.size_t(unsafe.Sizeof(metalEdFe{})))
	defer C.metal_free_buf(scratchBuf)
	hitBuf := C.metal_alloc_buf(ctx, C.size_t(unsafe.Sizeof(metalEdHitBuf{})))
	defer C.metal_free_buf(hitBuf)

	if paramsBuf == nil || targetsBuf == nil || tableBuf == nil || seedsBuf == nil || scratchBuf == nil || hitBuf == nil {
		log.Fatal("Failed to allocate Metal buffers")
	}

	pParams := (*metalEdParams)(C.metal_buf_ptr(paramsBuf))
	pTargets := unsafe.Slice((*metalTargetEntry)(C.metal_buf_ptr(targetsBuf)), len(targets))
	pTable := unsafe.Slice((*metalEdAffineNiels)(C.metal_buf_ptr(tableBuf)), len(table))
	pSeeds := unsafe.Slice((*byte)(C.metal_buf_ptr(seedsBuf)), numThreads*32)
	pHits := (*metalEdHitBuf)(C.metal_buf_ptr(hitBuf))

	copy(pTable, table)
	if _, err := rand.Read(pSeeds); err != nil {
		log.Fatalf("Failed to initialize GPU seeds: %v", err)
	}

	var mldsaSeed [mldsa.PrivateKeySize]byte
	rotateMLDSA := func() byte {
		if _, err := rand.Read(mldsaSeed[:]); err != nil {
			log.Fatalf("Failed to generate ML-DSA-44 seed: %v", err)
		}
		mk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mldsaSeed[:])
		if err != nil {
			log.Fatalf("Failed to derive ML-DSA-44 key: %v", err)
		}
		pk := mk.PublicKey().Bytes()
		return pk[len(pk)-1]
	}

	log.Printf("Searching %d %s target(s) on Metal (%s, %d GPU cores, %dx%d/batch), case %ssensitive, private key will %s passphrase protected",
		len(targets), ssh.KeyAlgoMLDSA44Ed25519, devName, gpuCores, numThreads, steps,
		map[bool]string{true: "in", false: ""}[ignoreCase],
		map[bool]string{true: "be", false: "NOT be"}[len(passphrase) > 0])

	mldsaLast := rotateMLDSA()
	copy(pTargets, buildTargetEntries(targets))
	lastMask, y7Mask := buildEd25519Masks(targets)
	*pParams = metalEdParams{
		NumThreads:    uint32(numThreads),
		Steps:         uint32(steps),
		TailBytes:     uint32(tailBytes),
		B64Len:        uint32(b64Len),
		NumTargets:    uint32(len(targets)),
		MaxHits:       metalMaxHits,
		MLDSALastByte: uint32(mldsaLast),
		LastByteMask:  lastMask,
		YLast7Mask:    y7Mask,
	}

	var errBuf [512]C.char
	bufs := [6]*C.metal_buf_t{paramsBuf, targetsBuf, tableBuf, seedsBuf, scratchBuf, hitBuf}
	var counter, found atomic.Int64
	remaining := len(targets)
	start := time.Now()
	startProgressReporter(&counter, &found, start)

	for remaining > 0 {
		pHits.Count = 0
		if C.metal_dispatch(ctx, C.METAL_KERNEL_ED25519, &bufs[0], 6,
			C.uint32_t(numThreads), metalEdTG, &errBuf[0], C.size_t(len(errBuf))) != 0 {
			log.Fatalf("Metal dispatch error: %s", C.GoString(&errBuf[0]))
		}
		counter.Add(int64(numThreads * steps))

		hitCount := int(min(pHits.Count, metalMaxHits))
		if hitCount > 0 {
			grouped := make(map[[32]byte][]int)
			var order [][32]byte
			for i := 0; i < hitCount; i++ {
				h := pHits.Hits[i]
				if int(h.TargetIdx) >= len(targets) {
					continue
				}
				if _, ok := grouped[h.Seed]; !ok {
					order = append(order, h.Seed)
				}
				grouped[h.Seed] = append(grouped[h.Seed], int(h.TargetIdx))
			}

			for _, edSeed := range order {
				var claimed []int
				for _, ti := range grouped[edSeed] {
					if targets[ti].found.CompareAndSwap(false, true) {
						claimed = append(claimed, ti)
					}
				}
				if len(claimed) == 0 {
					continue
				}

				var seed64 [mldsa.PrivateKeySize + 32]byte
				copy(seed64[:], mldsaSeed[:])
				copy(seed64[mldsa.PrivateKeySize:], edSeed[:])
				priv, err := ssh.NewCompositePrivateKey(ssh.KeyAlgoMLDSA44Ed25519, seed64[:])
				if err != nil {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("Failed to materialize composite key: %v", err)
					continue
				}
				pubKey, err := publicKeyString(priv.Public())
				if err != nil {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("Failed to encode public key: %v", err)
					continue
				}
				valid := true
				for _, ti := range claimed {
					if !strings.HasSuffix(pubKey, targets[ti].suffix) {
						valid = false
						break
					}
				}
				if !valid {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("Warning: GPU candidate suffix mismatch")
					continue
				}
				if err := saveKeyPair(pubKey, priv, passphrase); err != nil {
					for _, ti := range claimed {
						targets[ti].found.Store(false)
					}
					log.Printf("%v", err)
					continue
				}

				found.Add(1)
				remaining -= len(claimed)
				for _, ti := range claimed {
					pTargets[ti].Active = 0
				}

				// Immediately rotate ML-DSA-44 seed so no component key is reused across saved keys.
				pParams.MLDSALastByte = uint32(rotateMLDSA())
				// If suffixes depend on mldsa44_pk[1311] (>40 chars), stop processing stale hits
				// from this batch after rotating the ML-DSA-44 seed.
				if tailBytes == 33 {
					break
				}
			}
			lastMask, y7Mask := buildEd25519Masks(targets)
			pParams.LastByteMask = lastMask
			pParams.YLast7Mask = y7Mask
		}
	}
}
