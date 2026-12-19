//go:build !darwin || !cgo

package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"math/bits"
	"sync"

	"golang.org/x/crypto/ssh"
)

const (
	ed25519BatchSize = 256
	feMask51         = (uint64(1) << 51) - 1
)

// fe25519 represents an element of GF(2^255 - 19) in 5 radix-2^51 limbs.
type fe25519 [5]uint64

func feCarry(a fe25519) fe25519 {
	c0 := a[0] >> 51
	a[0] &= feMask51
	a[1] += c0
	c1 := a[1] >> 51
	a[1] &= feMask51
	a[2] += c1
	c2 := a[2] >> 51
	a[2] &= feMask51
	a[3] += c2
	c3 := a[3] >> 51
	a[3] &= feMask51
	a[4] += c3
	c4 := a[4] >> 51
	a[4] &= feMask51
	a[0] += c4 * 19
	c0 = a[0] >> 51
	a[0] &= feMask51
	a[1] += c0
	return a
}

func feAdd(a, b fe25519) fe25519 {
	return fe25519{
		a[0] + b[0],
		a[1] + b[1],
		a[2] + b[2],
		a[3] + b[3],
		a[4] + b[4],
	}
}

// feSub computes a - b mod p assuming b limbs < 2^52.
func feSub(a, b fe25519) fe25519 {
	// Add 4*p so every limb stays positive.
	return feCarry(fe25519{
		a[0] + 0x1fffffffffffb4 - b[0],
		a[1] + 0x1ffffffffffffc - b[1],
		a[2] + 0x1ffffffffffffc - b[2],
		a[3] + 0x1ffffffffffffc - b[3],
		a[4] + 0x1ffffffffffffc - b[4],
	})
}

func mulAdd128(hi, lo, a, b uint64) (uint64, uint64) {
	pHi, pLo := bits.Mul64(a, b)
	lo, c := bits.Add64(lo, pLo, 0)
	hi += pHi + c
	return hi, lo
}

func feMul(a, b fe25519) fe25519 {
	a0, a1, a2, a3, a4 := a[0], a[1], a[2], a[3], a[4]
	b0, b1, b2, b3, b4 := b[0], b[1], b[2], b[3], b[4]
	b1_19 := b1 * 19
	b2_19 := b2 * 19
	b3_19 := b3 * 19
	b4_19 := b4 * 19

	h0, l0 := bits.Mul64(a0, b0)
	h0, l0 = mulAdd128(h0, l0, a1, b4_19)
	h0, l0 = mulAdd128(h0, l0, a2, b3_19)
	h0, l0 = mulAdd128(h0, l0, a3, b2_19)
	h0, l0 = mulAdd128(h0, l0, a4, b1_19)

	h1, l1 := bits.Mul64(a0, b1)
	h1, l1 = mulAdd128(h1, l1, a1, b0)
	h1, l1 = mulAdd128(h1, l1, a2, b4_19)
	h1, l1 = mulAdd128(h1, l1, a3, b3_19)
	h1, l1 = mulAdd128(h1, l1, a4, b2_19)

	h2, l2 := bits.Mul64(a0, b2)
	h2, l2 = mulAdd128(h2, l2, a1, b1)
	h2, l2 = mulAdd128(h2, l2, a2, b0)
	h2, l2 = mulAdd128(h2, l2, a3, b4_19)
	h2, l2 = mulAdd128(h2, l2, a4, b3_19)

	h3, l3 := bits.Mul64(a0, b3)
	h3, l3 = mulAdd128(h3, l3, a1, b2)
	h3, l3 = mulAdd128(h3, l3, a2, b1)
	h3, l3 = mulAdd128(h3, l3, a3, b0)
	h3, l3 = mulAdd128(h3, l3, a4, b4_19)

	h4, l4 := bits.Mul64(a0, b4)
	h4, l4 = mulAdd128(h4, l4, a1, b3)
	h4, l4 = mulAdd128(h4, l4, a2, b2)
	h4, l4 = mulAdd128(h4, l4, a3, b1)
	h4, l4 = mulAdd128(h4, l4, a4, b0)

	// Carry propagation across 128-bit limb accumulators.
	c := (h0 << 13) | (l0 >> 51)
	r0 := l0 & feMask51

	l1, carry := bits.Add64(l1, c, 0)
	h1 += carry
	c = (h1 << 13) | (l1 >> 51)
	r1 := l1 & feMask51

	l2, carry = bits.Add64(l2, c, 0)
	h2 += carry
	c = (h2 << 13) | (l2 >> 51)
	r2 := l2 & feMask51

	l3, carry = bits.Add64(l3, c, 0)
	h3 += carry
	c = (h3 << 13) | (l3 >> 51)
	r3 := l3 & feMask51

	l4, carry = bits.Add64(l4, c, 0)
	h4 += carry
	c = (h4 << 13) | (l4 >> 51)
	r4 := l4 & feMask51

	r0 += c * 19
	c = r0 >> 51
	r0 &= feMask51
	r1 += c

	return fe25519{r0, r1, r2, r3, r4}
}

func feSqr(a fe25519) fe25519 {
	return feMul(a, a)
}

func fePow2k(a fe25519, k int) fe25519 {
	for i := 0; i < k; i++ {
		a = feSqr(a)
	}
	return a
}

// feInv computes a^(p-2) mod p = a^(2^255 - 21) mod p.
func feInv(z fe25519) fe25519 {
	t0 := feSqr(z)
	t1 := feSqr(feSqr(t0))
	t1 = feMul(z, t1)
	t0 = feMul(t0, t1)
	t2 := feSqr(t0)
	t1 = feMul(t1, t2)
	t2 = fePow2k(t1, 5)
	t1 = feMul(t2, t1)
	t2 = fePow2k(t1, 10)
	t2 = feMul(t2, t1)
	t3 := fePow2k(t2, 20)
	t2 = feMul(t3, t2)
	t2 = fePow2k(t2, 10)
	t1 = feMul(t2, t1)
	t2 = fePow2k(t1, 50)
	t2 = feMul(t2, t1)
	t3 = fePow2k(t2, 100)
	t2 = feMul(t3, t2)
	t2 = fePow2k(t2, 50)
	t1 = feMul(t2, t1)
	t1 = fePow2k(t1, 5)
	return feMul(t1, t0)
}

func feReduce(a fe25519) fe25519 {
	a = feCarry(a)
	q := (a[0] + 19) >> 51
	q = (a[1] + q) >> 51
	q = (a[2] + q) >> 51
	q = (a[3] + q) >> 51
	q = (a[4] + q) >> 51

	a[0] += 19 * q
	c := a[0] >> 51
	a[0] &= feMask51
	a[1] += c
	c = a[1] >> 51
	a[1] &= feMask51
	a[2] += c
	c = a[2] >> 51
	a[2] &= feMask51
	a[3] += c
	c = a[3] >> 51
	a[3] &= feMask51
	a[4] += c
	a[4] &= feMask51
	return a
}

func feToBytes(a fe25519, out *[32]byte) {
	a = feReduce(a)
	binary.LittleEndian.PutUint64(out[0:8], a[0]|(a[1]<<51))
	binary.LittleEndian.PutUint64(out[8:16], (a[1]>>13)|(a[2]<<38))
	binary.LittleEndian.PutUint64(out[16:24], (a[2]>>26)|(a[3]<<25))
	binary.LittleEndian.PutUint64(out[24:32], (a[3]>>39)|(a[4]<<12))
}

func feLSB(a fe25519) byte {
	a = feReduce(a)
	return byte(a[0] & 1)
}

func feFromBig(v *big.Int) fe25519 {
	var b [32]byte
	be := v.Bytes()
	// Convert big-endian to little-endian.
	for i := range be {
		b[len(be)-1-i] = be[i]
	}
	w0 := binary.LittleEndian.Uint64(b[0:8])
	w1 := binary.LittleEndian.Uint64(b[8:16])
	w2 := binary.LittleEndian.Uint64(b[16:24])
	w3 := binary.LittleEndian.Uint64(b[24:32])
	return fe25519{
		w0 & feMask51,
		((w0 >> 51) | (w1 << 13)) & feMask51,
		((w1 >> 38) | (w2 << 26)) & feMask51,
		((w2 >> 25) | (w3 << 39)) & feMask51,
		(w3 >> 12) & feMask51,
	}
}

type edExtPoint struct {
	x, y, z, t fe25519
}

type edAffineNiels struct {
	yPlusX  fe25519
	yMinusX fe25519
	t2d     fe25519
}

var (
	ed25519TableOnce sync.Once
	ed25519Table     [32][128]edAffineNiels
	ed25519D2        fe25519
)

func initEd25519Table() {
	ed25519TableOnce.Do(func() {
		p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

		// d = -121665 / 121666 mod p
		num := new(big.Int).Mod(big.NewInt(-121665), p)
		den := new(big.Int).ModInverse(big.NewInt(121666), p)
		d := new(big.Int).Mod(new(big.Int).Mul(num, den), p)
		d2 := new(big.Int).Mod(new(big.Int).Lsh(d, 1), p)
		ed25519D2 = feFromBig(d2)

		// RFC 8032 base point B: By = 4/5 mod p, Bx is positive (even) root.
		by := new(big.Int).Mod(new(big.Int).Mul(big.NewInt(4), new(big.Int).ModInverse(big.NewInt(5), p)), p)
		bx, _ := new(big.Int).SetString("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a", 16)

		base := edExtPoint{
			x: feFromBig(bx),
			y: feFromBig(by),
			z: fe25519{1},
		}
		base.t = feMul(base.x, base.y)

		// Build signed radix-256 table: ed25519Table[i][k-1] = k * 256^i * B for k = 1..128.
		curBase := base
		for i := 0; i < 32; i++ {
			acc := curBase
			for k := 0; k < 128; k++ {
				ed25519Table[i][k] = edToAffineNiels(acc)
				if k < 127 {
					acc = edAddExt(acc, curBase)
				}
			}
			// Advance curBase by 256 = 2^8 doublings (2 * 128*curBase = 256*curBase).
			curBase = edDouble(acc)
		}
	})
}

func edToAffineNiels(p edExtPoint) edAffineNiels {
	zInv := feInv(p.z)
	x := feReduce(feMul(p.x, zInv))
	y := feReduce(feMul(p.y, zInv))
	return edAffineNiels{
		yPlusX:  feReduce(feAdd(y, x)),
		yMinusX: feReduce(feSub(y, x)),
		t2d:     feReduce(feMul(feMul(x, y), ed25519D2)),
	}
}

func edDouble(p edExtPoint) edExtPoint {
	a := feSqr(p.x)
	b := feSqr(p.y)
	c := feSqr(p.z)
	c = feAdd(c, c)
	h := feAdd(a, b)
	xy := feAdd(p.x, p.y)
	e := feSub(h, feSqr(xy))
	g := feSub(a, b)
	f := feAdd(c, g)
	return edExtPoint{
		x: feMul(e, f),
		y: feMul(g, h),
		t: feMul(e, h),
		z: feMul(f, g),
	}
}

func edAddExt(p, q edExtPoint) edExtPoint {
	a := feMul(feSub(p.y, p.x), feSub(q.y, q.x))
	b := feMul(feAdd(p.y, p.x), feAdd(q.y, q.x))
	c := feMul(feMul(p.t, q.t), ed25519D2)
	d := feMul(p.z, q.z)
	d = feAdd(d, d)
	e := feSub(b, a)
	f := feSub(d, c)
	g := feAdd(d, c)
	h := feAdd(b, a)
	return edExtPoint{
		x: feMul(e, f),
		y: feMul(g, h),
		t: feMul(e, h),
		z: feMul(f, g),
	}
}

func edAddAffineNiels(p edExtPoint, q *edAffineNiels) edExtPoint {
	a := feMul(feSub(p.y, p.x), q.yMinusX)
	b := feMul(feAdd(p.y, p.x), q.yPlusX)
	c := feMul(p.t, q.t2d)
	d := feAdd(p.z, p.z)
	e := feSub(b, a)
	f := feSub(d, c)
	g := feAdd(d, c)
	h := feAdd(b, a)
	return edExtPoint{
		x: feMul(e, f),
		y: feMul(g, h),
		t: feMul(e, h),
		z: feMul(f, g),
	}
}

func edSubAffineNiels(p edExtPoint, q *edAffineNiels) edExtPoint {
	a := feMul(feSub(p.y, p.x), q.yPlusX)
	b := feMul(feAdd(p.y, p.x), q.yMinusX)
	c := feMul(p.t, q.t2d)
	d := feAdd(p.z, p.z)
	e := feSub(b, a)
	f := feAdd(d, c)
	g := feSub(d, c)
	h := feAdd(b, a)
	return edExtPoint{
		x: feMul(e, f),
		y: feMul(g, h),
		t: feMul(e, h),
		z: feMul(f, g),
	}
}

// edScalarBaseMult computes [scalar]*B from a 32-byte Ed25519 seed, returning
// the unnormalized extended point (X, Y, Z) for batch inversion.
func edScalarBaseMultFromSeed(seed *[32]byte) edExtPoint {
	h := sha512.Sum512(seed[:])
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64

	var digits [32]int16
	var carry int16
	for i := 0; i < 31; i++ {
		v := int16(h[i]) + carry
		if v >= 128 {
			digits[i] = v - 256
			carry = 1
		} else {
			digits[i] = v
			carry = 0
		}
	}
	digits[31] = int16(h[31]) + carry // in [64, 128], always positive

	// Initialize from the highest digit (always in [64, 128]).
	q31 := &ed25519Table[31][digits[31]-1]
	// Recover (x, y) from (y+x, y-x) by adding identity (0, 1, 1, 0) + q31:
	// A = yMinusX, B = yPlusX, C = 0, D = 2 -> E = 2x, F = 2, G = 2, H = 2y.
	e := feSub(q31.yPlusX, q31.yMinusX)
	hSum := feCarry(feAdd(q31.yPlusX, q31.yMinusX))
	p := edExtPoint{
		x: feCarry(feAdd(e, e)),
		y: feCarry(feAdd(hSum, hSum)),
		t: feMul(e, hSum),
		z: fe25519{4},
	}

	for i := 0; i < 31; i++ {
		d := digits[i]
		if d > 0 {
			p = edAddAffineNiels(p, &ed25519Table[i][d-1])
		} else if d < 0 {
			p = edSubAffineNiels(p, &ed25519Table[i][-d-1])
		}
	}
	return p
}

// mldsa44Generator searches ssh-mldsa44-ed25519 keys. Because the 32-byte
// Ed25519 public key sits at the end of the 1371-byte wire blob (1371 % 3 == 0),
// suffixes up to 42 characters depend only on the Ed25519 half; Ed25519 public
// keys are generated in batches using a signed radix-256 basepoint table and
// Montgomery batch inversion. The ML-DSA-44 seed is rotated whenever a matched
// key pair is saved so no component key is ever reused across saved keys.
type mldsa44Generator struct {
	rng        io.Reader
	mldsaSeed  [mldsa.PrivateKeySize]byte
	edSeeds    [ed25519BatchSize][ed25519.SeedSize]byte
	pts        [ed25519BatchSize]edExtPoint
	prod       [ed25519BatchSize]fe25519
	hitEdSeed  [ed25519.SeedSize]byte
	blob       []byte
	encodeFrom int
	b64Buf     []byte
}

func newMLDSA44Generator(rng io.Reader, maxSuffixLen int) (*mldsa44Generator, error) {
	initEd25519Table()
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

func (g *mldsa44Generator) nextBatch(targets []target) (int, []*target, error) {
	for i := 0; i < ed25519BatchSize; i++ {
		if _, err := io.ReadFull(g.rng, g.edSeeds[i][:]); err != nil {
			return i, nil, err
		}
		p := edScalarBaseMultFromSeed(&g.edSeeds[i])
		g.pts[i] = p
		if i == 0 {
			g.prod[0] = p.z
		} else {
			g.prod[i] = feMul(g.prod[i-1], p.z)
		}
	}

	inv := feInv(g.prod[ed25519BatchSize-1])
	var pubBytes [32]byte
	edOff := len(g.blob) - ed25519.PublicKeySize

	for i := ed25519BatchSize - 1; i >= 0; i-- {
		var zInv fe25519
		if i > 0 {
			zInv = feMul(inv, g.prod[i-1])
			inv = feMul(inv, g.pts[i].z)
		} else {
			zInv = inv
		}

		y := feMul(g.pts[i].y, zInv)
		x := feMul(g.pts[i].x, zInv)
		feToBytes(y, &pubBytes)
		pubBytes[31] |= feLSB(x) << 7

		copy(g.blob[edOff:], pubBytes[:])
		base64.StdEncoding.Encode(g.b64Buf, g.blob[g.encodeFrom:])
		if matched := matchTargets(string(g.b64Buf), targets); len(matched) > 0 {
			g.hitEdSeed = g.edSeeds[i]
			return ed25519BatchSize, matched, nil
		}
	}
	return ed25519BatchSize, nil, nil
}

func (g *mldsa44Generator) materialize() (string, crypto.PrivateKey, error) {
	var seed [mldsa.PrivateKeySize + ed25519.SeedSize]byte
	copy(seed[:], g.mldsaSeed[:])
	copy(seed[mldsa.PrivateKeySize:], g.hitEdSeed[:])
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
