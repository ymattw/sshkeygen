//go:build !darwin || !cgo

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"math/bits"
	"sync"
)

const p384BatchSize = 256

// p384Fe represents a field element mod p = 2^384 - 2^128 - 2^96 + 2^32 - 1
// in 6 little-endian uint64 limbs.
type p384Fe [6]uint64

// NIST P-384 prime p in little-endian uint64 limbs.
var p384P = p384Fe{
	0x00000000ffffffff,
	0xffffffff00000000,
	0xfffffffffffffffe,
	0xffffffffffffffff,
	0xffffffffffffffff,
	0xffffffffffffffff,
}

var (
	p384InitOnce sync.Once
	p384PBig     *big.Int
	p384NBig     *big.Int
	p384OneMont  p384Fe // R mod p
	p384R2Mont   p384Fe // R^2 mod p
	p384GxMont   p384Fe
	p384GyMont   p384Fe
)

func initP384() {
	p384InitOnce.Do(func() {
		params := elliptic.P384().Params()
		p384PBig = new(big.Int).Set(params.P)
		p384NBig = new(big.Int).Set(params.N)

		r := new(big.Int).Lsh(big.NewInt(1), 384)
		rModP := new(big.Int).Mod(r, p384PBig)
		r2ModP := new(big.Int).Mod(new(big.Int).Mul(rModP, rModP), p384PBig)

		p384OneMont = p384FeFromBig(rModP)
		p384R2Mont = p384FeFromBig(r2ModP)
		p384GxMont = p384ToMont(p384FeFromBig(params.Gx))
		p384GyMont = p384ToMont(p384FeFromBig(params.Gy))
	})
}

func p384FeFromBig(v *big.Int) p384Fe {
	var b [48]byte
	v.FillBytes(b[:])
	return p384Fe{
		binary.BigEndian.Uint64(b[40:48]),
		binary.BigEndian.Uint64(b[32:40]),
		binary.BigEndian.Uint64(b[24:32]),
		binary.BigEndian.Uint64(b[16:24]),
		binary.BigEndian.Uint64(b[8:16]),
		binary.BigEndian.Uint64(b[0:8]),
	}
}

func p384FeToBytes(a p384Fe, out *[48]byte) {
	binary.BigEndian.PutUint64(out[0:8], a[5])
	binary.BigEndian.PutUint64(out[8:16], a[4])
	binary.BigEndian.PutUint64(out[16:24], a[3])
	binary.BigEndian.PutUint64(out[24:32], a[2])
	binary.BigEndian.PutUint64(out[32:40], a[1])
	binary.BigEndian.PutUint64(out[40:48], a[0])
}

func p384Add(a, b p384Fe) p384Fe {
	var s p384Fe
	var c uint64
	s[0], c = bits.Add64(a[0], b[0], 0)
	s[1], c = bits.Add64(a[1], b[1], c)
	s[2], c = bits.Add64(a[2], b[2], c)
	s[3], c = bits.Add64(a[3], b[3], c)
	s[4], c = bits.Add64(a[4], b[4], c)
	s[5], c = bits.Add64(a[5], b[5], c)

	var d p384Fe
	var br uint64
	d[0], br = bits.Sub64(s[0], p384P[0], 0)
	d[1], br = bits.Sub64(s[1], p384P[1], br)
	d[2], br = bits.Sub64(s[2], p384P[2], br)
	d[3], br = bits.Sub64(s[3], p384P[3], br)
	d[4], br = bits.Sub64(s[4], p384P[4], br)
	d[5], br = bits.Sub64(s[5], p384P[5], br)

	if c != 0 || br == 0 {
		return d
	}
	return s
}

func p384Sub(a, b p384Fe) p384Fe {
	var d p384Fe
	var br uint64
	d[0], br = bits.Sub64(a[0], b[0], 0)
	d[1], br = bits.Sub64(a[1], b[1], br)
	d[2], br = bits.Sub64(a[2], b[2], br)
	d[3], br = bits.Sub64(a[3], b[3], br)
	d[4], br = bits.Sub64(a[4], b[4], br)
	d[5], br = bits.Sub64(a[5], b[5], br)
	if br != 0 {
		var c uint64
		d[0], c = bits.Add64(d[0], p384P[0], 0)
		d[1], c = bits.Add64(d[1], p384P[1], c)
		d[2], c = bits.Add64(d[2], p384P[2], c)
		d[3], c = bits.Add64(d[3], p384P[3], c)
		d[4], c = bits.Add64(d[4], p384P[4], c)
		d[5], _ = bits.Add64(d[5], p384P[5], c)
	}
	return d
}

// p384Mul computes Montgomery multiplication a * b * R^-1 mod p via CIOS.
// Since p[0] = 2^32 - 1, -p^-1 mod 2^64 = 2^32 + 1, so m = t0 + (t0 << 32).
func p384Mul(a, b p384Fe) p384Fe {
	var t0, t1, t2, t3, t4, t5, t6 uint64
	var hi, lo, c, c1, c2, carry, t7 uint64

	for i := 0; i < 6; i++ {
		ai := a[i]

		hi, lo = bits.Mul64(ai, b[0])
		t0, c = bits.Add64(t0, lo, 0)
		carry = hi + c

		hi, lo = bits.Mul64(ai, b[1])
		lo, c1 = bits.Add64(lo, t1, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t1 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(ai, b[2])
		lo, c1 = bits.Add64(lo, t2, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t2 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(ai, b[3])
		lo, c1 = bits.Add64(lo, t3, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t3 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(ai, b[4])
		lo, c1 = bits.Add64(lo, t4, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t4 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(ai, b[5])
		lo, c1 = bits.Add64(lo, t5, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t5 = lo
		carry = hi + c1 + c2

		t6, t7 = bits.Add64(t6, carry, 0)

		// Montgomery reduction step: add m * p and shift right by 64 bits.
		m := t0 + (t0 << 32)

		hi, lo = bits.Mul64(m, 0x00000000ffffffff)
		_, c1 = bits.Add64(t0, lo, 0)
		carry = hi + c1

		hi, lo = bits.Mul64(m, 0xffffffff00000000)
		lo, c1 = bits.Add64(lo, t1, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t0 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(m, 0xfffffffffffffffe)
		lo, c1 = bits.Add64(lo, t2, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t1 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(m, 0xffffffffffffffff)
		lo, c1 = bits.Add64(lo, t3, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t2 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(m, 0xffffffffffffffff)
		lo, c1 = bits.Add64(lo, t4, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t3 = lo
		carry = hi + c1 + c2

		hi, lo = bits.Mul64(m, 0xffffffffffffffff)
		lo, c1 = bits.Add64(lo, t5, 0)
		lo, c2 = bits.Add64(lo, carry, 0)
		t4 = lo
		carry = hi + c1 + c2

		t5, c1 = bits.Add64(t6, carry, 0)
		t6 = t7 + c1
	}

	var d p384Fe
	var br uint64
	d[0], br = bits.Sub64(t0, p384P[0], 0)
	d[1], br = bits.Sub64(t1, p384P[1], br)
	d[2], br = bits.Sub64(t2, p384P[2], br)
	d[3], br = bits.Sub64(t3, p384P[3], br)
	d[4], br = bits.Sub64(t4, p384P[4], br)
	d[5], br = bits.Sub64(t5, p384P[5], br)
	if t6 != 0 || br == 0 {
		return d
	}
	return p384Fe{t0, t1, t2, t3, t4, t5}
}

func p384ToMont(a p384Fe) p384Fe {
	return p384Mul(a, p384R2Mont)
}

func p384FromMont(a p384Fe) p384Fe {
	return p384Mul(a, p384Fe{1})
}

func p384InvMont(a p384Fe) p384Fe {
	var b [48]byte
	p384FeToBytes(p384FromMont(a), &b)
	v := new(big.Int).SetBytes(b[:])
	v.ModInverse(v, p384PBig)
	return p384ToMont(p384FeFromBig(v))
}

type p384Jac struct {
	x, y, z p384Fe
}

// p384AddAffineG adds the affine generator G=(p384GxMont, p384GyMont) to a
// Jacobian point p1 (madd-2007-bl). All coordinates are in Montgomery form.
func p384AddAffineG(p1 p384Jac) p384Jac {
	z1z1 := p384Mul(p1.z, p1.z)
	u2 := p384Mul(p384GxMont, z1z1)
	s2 := p384Mul(p384Mul(p384GyMont, p1.z), z1z1)
	h := p384Sub(u2, p1.x)
	hh := p384Mul(h, h)
	i := p384Add(hh, hh)
	i = p384Add(i, i)
	j := p384Mul(h, i)
	r := p384Sub(s2, p1.y)
	r = p384Add(r, r)
	v := p384Mul(p1.x, i)

	x3 := p384Sub(p384Sub(p384Mul(r, r), j), p384Add(v, v))
	y1j := p384Mul(p1.y, j)
	y3 := p384Sub(p384Mul(r, p384Sub(v, x3)), p384Add(y1j, y1j))
	z3 := p384Mul(p1.z, h)
	z3 = p384Add(z3, z3)
	return p384Jac{x: x3, y: y3, z: z3}
}

// p384Generator searches ecdsa-sha2-nistp384 keys using incremental Jacobian
// point addition (Q_{i+1} = Q_i + G) with Montgomery batch inversion. Because
// the 48-byte Y coordinate ends the 136-byte SSH public key blob, only affine
// Y is computed in the hot loop (valid for suffixes up to 62 characters).
type p384Generator struct {
	rng       io.Reader
	baseD     *big.Int
	cur       p384Jac
	pts       [p384BatchSize]p384Jac
	prod      [p384BatchSize]p384Fe
	tailBytes int
	b64Buf    []byte
	hitD      *big.Int
}

func newP384Generator(rng io.Reader, maxSuffixLen int) (*p384Generator, error) {
	initP384()
	extraGroups := (max(0, maxSuffixLen-2) + 3) / 4
	tailBytes := 1 + 3*extraGroups
	g := &p384Generator{
		rng:       rng,
		tailBytes: tailBytes,
		b64Buf:    make([]byte, base64.RawStdEncoding.EncodedLen(tailBytes)),
	}
	if err := g.resetStart(); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *p384Generator) resetStart() error {
	var buf [48]byte
	for {
		if _, err := io.ReadFull(g.rng, buf[:]); err != nil {
			return err
		}
		d := new(big.Int).SetBytes(buf[:])
		if d.Sign() > 0 && d.Cmp(p384NBig) < 0 {
			x, y := elliptic.P384().ScalarBaseMult(d.Bytes())
			g.baseD = d
			g.cur = p384Jac{
				x: p384ToMont(p384FeFromBig(x)),
				y: p384ToMont(p384FeFromBig(y)),
				z: p384OneMont,
			}
			return nil
		}
	}
}

func (g *p384Generator) nextBatch(targets []target) (int, []*target, error) {
	batchStartD := new(big.Int).Set(g.baseD)

	q := g.cur
	for i := 0; i < p384BatchSize; i++ {
		g.pts[i] = q
		if i == 0 {
			g.prod[0] = q.z
		} else {
			g.prod[i] = p384Mul(g.prod[i-1], q.z)
		}
		q = p384AddAffineG(q)
	}
	g.cur = q
	g.baseD.Add(g.baseD, big.NewInt(p384BatchSize))
	if g.baseD.Cmp(p384NBig) >= 0 {
		g.baseD.Sub(g.baseD, p384NBig)
	}

	inv := p384InvMont(g.prod[p384BatchSize-1])
	var yBytes [48]byte

	for i := p384BatchSize - 1; i >= 0; i-- {
		var zInv p384Fe
		if i > 0 {
			zInv = p384Mul(inv, g.prod[i-1])
			inv = p384Mul(inv, g.pts[i].z)
		} else {
			zInv = inv
		}

		zInv2 := p384Mul(zInv, zInv)
		zInv3 := p384Mul(zInv2, zInv)
		yAff := p384FromMont(p384Mul(g.pts[i].y, zInv3))
		p384FeToBytes(yAff, &yBytes)

		base64.RawStdEncoding.Encode(g.b64Buf, yBytes[48-g.tailBytes:])
		if matched := matchTargets(string(g.b64Buf), targets); len(matched) > 0 {
			hitD := new(big.Int).Add(batchStartD, big.NewInt(int64(i)))
			if hitD.Cmp(p384NBig) >= 0 {
				hitD.Sub(hitD, p384NBig)
			}
			g.hitD = hitD
			return p384BatchSize, matched, nil
		}
	}
	return p384BatchSize, nil, nil
}

func (g *p384Generator) materialize() (string, crypto.PrivateKey, error) {
	curve := elliptic.P384()
	x, y := curve.ScalarBaseMult(g.hitD.Bytes())
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: new(big.Int).Set(g.hitD),
	}
	pubKey, err := publicKeyString(&priv.PublicKey)
	if err != nil {
		return "", nil, err
	}
	return pubKey, priv, nil
}

func (g *p384Generator) onSaved() error {
	return g.resetStart()
}
