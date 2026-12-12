// Keccak-f[1600] with the two sponges leanSPHINCS uses: Keccak-256 (Ethereum's, padding 0x01) and SHAKE256 (FIPS 202,
// padding 0x1F), on bytes, with no hex conversion: leanSPHINCS hashes hundreds of thousands of short inputs.
// Checked against the known answers of ethereum/lean-sphincs formal/Tests/Vectors.lean and ethers' keccak256.
//
// The state is 25 lanes of 64 bits, each as two 32-bit words (low, high) in a Uint32Array, read as little-endian
// bytes through a Uint8Array view of the same memory (every platform JavaScript runs on is little-endian; checked).

if (new Uint8Array(new Uint32Array([1]).buffer)[0] !== 1) throw new Error('keccak.js needs a little-endian platform');

const RATE = 136; // bytes, for both Keccak-256 and SHAKE256 (capacity 512 bits)

// round constants, low and high words
const RC = [
  0x00000001, 0x00000000, 0x00008082, 0x00000000, 0x0000808a, 0x80000000, 0x80008000, 0x80000000,
  0x0000808b, 0x00000000, 0x80000001, 0x00000000, 0x80008081, 0x80000000, 0x00008009, 0x80000000,
  0x0000008a, 0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000,
  0x8000808b, 0x00000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000, 0x00008003, 0x80000000,
  0x00008002, 0x80000000, 0x00000080, 0x80000000, 0x0000800a, 0x00000000, 0x8000000a, 0x80000000,
  0x80008081, 0x80000000, 0x00008080, 0x80000000, 0x80000001, 0x00000000, 0x80008008, 0x80000000,
];
// rotation of lane x + 5y, and its destination after pi: B[y + 5 * ((2x + 3y) % 5)]
const ROT = new Int32Array(25);
const PI = new Int32Array(25);
{
  const r = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];
  for (let x = 0; x < 5; x++) {
    for (let y = 0; y < 5; y++) {
      ROT[x + 5 * y] = r[x][y];
      PI[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5);
    }
  }
}
const C = new Uint32Array(10);
const B = new Uint32Array(50);

/** Keccak-f[1600] on the state, in place. */
export function keccakF1600(s) {
  for (let round = 0; round < 24; round++) {
    // theta
    for (let x = 0; x < 5; x++) {
      const i = 2 * x;
      C[i] = s[i] ^ s[i + 10] ^ s[i + 20] ^ s[i + 30] ^ s[i + 40];
      C[i + 1] = s[i + 1] ^ s[i + 11] ^ s[i + 21] ^ s[i + 31] ^ s[i + 41];
    }
    for (let x = 0; x < 5; x++) {
      const p = 2 * ((x + 4) % 5);
      const n = 2 * ((x + 1) % 5);
      const nl = C[n];
      const nh = C[n + 1];
      const dl = C[p] ^ ((nl << 1) | (nh >>> 31));
      const dh = C[p + 1] ^ ((nh << 1) | (nl >>> 31));
      for (let y = 0; y < 25; y += 5) {
        const i = 2 * (x + y);
        s[i] ^= dl;
        s[i + 1] ^= dh;
      }
    }
    // rho and pi
    for (let i = 0; i < 25; i++) {
      const lo = s[2 * i];
      const hi = s[2 * i + 1];
      const r = ROT[i];
      const d = 2 * PI[i];
      if (r === 0) {
        B[d] = lo; B[d + 1] = hi;
      } else if (r < 32) {
        B[d] = (lo << r) | (hi >>> (32 - r));
        B[d + 1] = (hi << r) | (lo >>> (32 - r));
      } else if (r === 32) {
        B[d] = hi; B[d + 1] = lo;
      } else {
        const m = r - 32;
        B[d] = (hi << m) | (lo >>> (32 - m));
        B[d + 1] = (lo << m) | (hi >>> (32 - m));
      }
    }
    // chi
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        const i = 2 * (x + y);
        const a = 2 * (((x + 1) % 5) + y);
        const b = 2 * (((x + 2) % 5) + y);
        s[i] = B[i] ^ (~B[a] & B[b]);
        s[i + 1] = B[i + 1] ^ (~B[a + 1] & B[b + 1]);
      }
    }
    // iota
    s[0] ^= RC[2 * round];
    s[1] ^= RC[2 * round + 1];
  }
}

const state = new Uint32Array(50);
const state8 = new Uint8Array(state.buffer);

function absorb(data, pad) {
  state.fill(0);
  let off = 0;
  while (data.length - off >= RATE) {
    for (let k = 0; k < RATE; k++) state8[k] ^= data[off + k];
    keccakF1600(state);
    off += RATE;
  }
  const rest = data.length - off;
  for (let k = 0; k < rest; k++) state8[k] ^= data[off + k];
  state8[rest] ^= pad;
  state8[RATE - 1] ^= 0x80;
  keccakF1600(state);
}

/** Keccak-256 (Ethereum's) of bytes; `outLen` bytes of the digest (default 32), from its start. */
export function keccak256(data, outLen = 32) {
  absorb(data, 0x01);
  return state8.slice(0, outLen);
}

/** SHAKE256 of bytes, read to `outLen` bytes. */
export function shake256(data, outLen) {
  absorb(data, 0x1f);
  const out = new Uint8Array(outLen);
  let off = 0;
  for (;;) {
    const take = Math.min(RATE, outLen - off);
    out.set(state8.subarray(0, take), off);
    off += take;
    if (off >= outLen) return out;
    keccakF1600(state);
  }
}
