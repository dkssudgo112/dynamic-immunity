//! `hashlib.sha1(data).hexdigest()` and `hashlib.sha256(data).hexdigest()` (FIPS 180-4).
//!
//! The engine uses them to name things, not to keep secrets: SHA-1 for the client fingerprint and
//! SHA-256 for the digest that stands in for a secret header in a stored view.

/// The message in 64-byte blocks, with the padding FIPS 180-4 puts after it.
fn blocks(data: &[u8], mut each: impl FnMut(&[u8; 64])) {
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        if let Ok(block) = chunk.try_into() {
            each(block);
        }
    }
    let rest = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let padded = if rest.len() < 56 { 64 } else { 128 };
    tail[padded - 8..padded].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
    for chunk in tail[..padded].chunks_exact(64) {
        if let Ok(block) = chunk.try_into() {
            each(block);
        }
    }
}

fn words(block: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    w
}

fn hexdigest(words: &[u32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(words.len() * 8);
    for byte in words.iter().flat_map(|word| word.to_be_bytes()) {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

/// `hashlib.sha1(data).hexdigest()`.
pub fn sha1(data: &[u8]) -> String {
    let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    blocks(data, |block| {
        // The eighty words of the schedule, sixteen kept at a time.
        let mut w = words(block);
        let mut word = |t: usize| -> u32 {
            if t >= 16 {
                w[t & 15] = (w[(t + 13) & 15] ^ w[(t + 8) & 15] ^ w[(t + 2) & 15] ^ w[t & 15]).rotate_left(1);
            }
            w[t & 15]
        };
        let [mut a, mut b, mut c, mut d, mut e] = state;
        let round = |f: u32, k: u32, word: u32, v: &mut [u32; 5]| {
            let next = v[0].rotate_left(5).wrapping_add(f).wrapping_add(v[4]).wrapping_add(k).wrapping_add(word);
            *v = [next, v[0], v[1].rotate_left(30), v[2], v[3]];
        };
        let mut v = [a, b, c, d, e];
        for t in 0..20 {
            round((v[1] & v[2]) | (!v[1] & v[3]), 0x5A827999, word(t), &mut v);
        }
        for t in 20..40 {
            round(v[1] ^ v[2] ^ v[3], 0x6ED9EBA1, word(t), &mut v);
        }
        for t in 40..60 {
            round((v[1] & v[2]) | (v[1] & v[3]) | (v[2] & v[3]), 0x8F1BBCDC, word(t), &mut v);
        }
        for t in 60..80 {
            round(v[1] ^ v[2] ^ v[3], 0xCA62C1D6, word(t), &mut v);
        }
        [a, b, c, d, e] = v;
        for (sum, value) in state.iter_mut().zip([a, b, c, d, e]) {
            *sum = sum.wrapping_add(value);
        }
    });
    hexdigest(&state)
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// `hashlib.sha256(data).hexdigest()`.
pub fn sha256(data: &[u8]) -> String {
    let mut state: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    blocks(data, |block| {
        let mut w = words(block);
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (t, &k) in K256.iter().enumerate() {
            if t >= 16 {
                let (w15, w2) = (w[(t + 1) & 15], w[(t + 14) & 15]);
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                w[t & 15] = w[t & 15].wrapping_add(s0).wrapping_add(w[(t + 9) & 15]).wrapping_add(s1);
            }
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let first = h.wrapping_add(s1).wrapping_add(choice).wrapping_add(k).wrapping_add(w[t & 15]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(first), c, b, a, first.wrapping_add(s0.wrapping_add(majority)));
        }
        for (sum, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *sum = sum.wrapping_add(value);
        }
    });
    hexdigest(&state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_test_vectors() {
        assert_eq!(sha1(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(sha1(&[b'a'; 1_000_000]), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
        assert_eq!(sha1(b"The quick brown fox jumps over the lazy dog"), "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12");
    }

    #[test]
    fn sha256_test_vectors() {
        assert_eq!(sha256(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(sha256(&[b'a'; 1_000_000]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn every_length_around_the_padding() {
        // The digests of 0..=130 bytes of 'x', hashed together, as Python gives them:
        //   h = hashlib.sha256(); [h.update(hashlib.sha1(b"x" * n).hexdigest().encode()) for n in range(131)]; h.hexdigest()
        let mut all = String::new();
        let mut all256 = String::new();
        for length in 0..=130 {
            all.push_str(&sha1(&vec![b'x'; length]));
            all256.push_str(&sha256(&vec![b'x'; length]));
        }
        assert_eq!(sha256(all.as_bytes()), SHA1_OF_LENGTHS);
        assert_eq!(sha256(all256.as_bytes()), SHA256_OF_LENGTHS);
    }

    const SHA1_OF_LENGTHS: &str = "facee801ed132f66bb84e0ea98b7a388da3efb5084ea6b8942209f47b8390098";
    const SHA256_OF_LENGTHS: &str = "87aca1c44bc7ba8897768170211f0a02063de70801131ff86c7edb9ce32c6a50";
}
