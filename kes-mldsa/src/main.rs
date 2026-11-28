use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn blake2b_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2bVar::new(32).expect("valid size");
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("valid size");
    out
}

fn hash_pair(lhs: &[u8], rhs: &[u8]) -> [u8; 32] {
    blake2b_256(&[lhs, rhs])
}

fn seed_split(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let l = blake2b_256(&[&[1u8], seed]);
    let r = blake2b_256(&[&[2u8], seed]);
    (l, r)
}

trait Leaf {
    const PK_LEN: usize;
    const SIG_LEN: usize;
    fn name() -> &'static str;
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>);
    fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8>;
    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

fn vk_len<L: Leaf>(depth: u32) -> usize {
    if depth == 0 {
        L::PK_LEN
    } else {
        32
    }
}

fn subtree_vk<L: Leaf>(seed: &[u8; 32], depth: u32) -> Vec<u8> {
    if depth == 0 {
        let (pk, _sk) = L::keygen(seed);
        pk
    } else {
        let (sl, sr) = seed_split(seed);
        let l = subtree_vk::<L>(&sl, depth - 1);
        let r = subtree_vk::<L>(&sr, depth - 1);
        hash_pair(&l, &r).to_vec()
    }
}

fn kes_sign<L: Leaf>(seed: &[u8; 32], depth: u32, period: u32, msg: &[u8]) -> Vec<u8> {
    if depth == 0 {
        let (_pk, sk) = L::keygen(seed);
        return L::sign(&sk, msg);
    }
    let half = 1u32 << (depth - 1);
    let (sl, sr) = seed_split(seed);
    let lhs_vk = subtree_vk::<L>(&sl, depth - 1);
    let rhs_vk = subtree_vk::<L>(&sr, depth - 1);
    let sigma = if period < half {
        kes_sign::<L>(&sl, depth - 1, period, msg)
    } else {
        kes_sign::<L>(&sr, depth - 1, period - half, msg)
    };
    let mut out = sigma;
    out.extend_from_slice(&lhs_vk);
    out.extend_from_slice(&rhs_vk);
    out
}

fn kes_verify<L: Leaf>(root_vk: &[u8], depth: u32, period: u32, msg: &[u8], sig: &[u8]) -> bool {
    if depth == 0 {
        return L::verify(root_vk, msg, sig);
    }
    let child_vk = vk_len::<L>(depth - 1);
    if sig.len() < 2 * child_vk {
        return false;
    }
    let split = sig.len() - 2 * child_vk;
    let sigma = &sig[..split];
    let lhs_vk = &sig[split..split + child_vk];
    let rhs_vk = &sig[split + child_vk..];
    if hash_pair(lhs_vk, rhs_vk).as_slice() != root_vk {
        return false;
    }
    let half = 1u32 << (depth - 1);
    if period < half {
        kes_verify::<L>(lhs_vk, depth - 1, period, msg, sigma)
    } else {
        kes_verify::<L>(rhs_vk, depth - 1, period - half, msg, sigma)
    }
}

fn expected_sig_len<L: Leaf>(depth: u32) -> usize {
    L::SIG_LEN + 2 * L::PK_LEN + (depth.saturating_sub(1) as usize) * 2 * 32
}

struct Ed25519Leaf;
impl Leaf for Ed25519Leaf {
    const PK_LEN: usize = 32;
    const SIG_LEN: usize = 64;
    fn name() -> &'static str {
        "Ed25519"
    }
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(seed);
        let pk = sk.verifying_key();
        (pk.to_bytes().to_vec(), seed.to_vec())
    }
    fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
        use ed25519_dalek::{Signer, SigningKey};
        let mut s = [0u8; 32];
        s.copy_from_slice(&sk[..32]);
        let key = SigningKey::from_bytes(&s);
        key.sign(msg).to_bytes().to_vec()
    }
    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let mut pb = [0u8; 32];
        if pk.len() != 32 || sig.len() != 64 {
            return false;
        }
        pb.copy_from_slice(pk);
        let vk = match VerifyingKey::from_bytes(&pb) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let mut sb = [0u8; 64];
        sb.copy_from_slice(sig);
        vk.verify(msg, &Signature::from_bytes(&sb)).is_ok()
    }
}

struct MlDsa44Leaf;
impl Leaf for MlDsa44Leaf {
    const PK_LEN: usize = fips204::ml_dsa_44::PK_LEN;
    const SIG_LEN: usize = fips204::ml_dsa_44::SIG_LEN;
    fn name() -> &'static str {
        "ML-DSA-44"
    }
    fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use fips204::ml_dsa_44;
        use fips204::traits::{KeyGen, SerDes};
        let mut rng = ChaCha20Rng::from_seed(*seed);
        let (pk, sk) = ml_dsa_44::KG::try_keygen_with_rng(&mut rng).expect("keygen");
        (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
    }
    fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
        use fips204::ml_dsa_44;
        use fips204::traits::{SerDes, Signer};
        let mut sb = [0u8; fips204::ml_dsa_44::SK_LEN];
        sb.copy_from_slice(&sk[..fips204::ml_dsa_44::SK_LEN]);
        let key = ml_dsa_44::PrivateKey::try_from_bytes(sb).expect("sk");
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let sig = key.try_sign_with_rng(&mut rng, msg, &[]).expect("sign");
        sig.to_vec()
    }
    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use fips204::ml_dsa_44;
        use fips204::traits::{SerDes, Verifier};
        if pk.len() != fips204::ml_dsa_44::PK_LEN || sig.len() != fips204::ml_dsa_44::SIG_LEN {
            return false;
        }
        let mut pb = [0u8; fips204::ml_dsa_44::PK_LEN];
        pb.copy_from_slice(pk);
        let vk = match ml_dsa_44::PublicKey::try_from_bytes(pb) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let mut sb = [0u8; fips204::ml_dsa_44::SIG_LEN];
        sb.copy_from_slice(sig);
        vk.verify(msg, &sb, &[])
    }
}

fn run<L: Leaf>(depth: u32) {
    let master = [42u8; 32];
    let root = subtree_vk::<L>(&master, depth);
    let msg = b"cardano block header body under a post quantum KES leaf";
    let periods = 1u32 << depth;

    let exp = expected_sig_len::<L>(depth);
    let mut all_ok = true;
    let mut size_ok = true;
    let mut sig0 = 0usize;
    for p in 0..periods {
        let sig = kes_sign::<L>(&master, depth, p, msg);
        if p == 0 {
            sig0 = sig.len();
        }
        if sig.len() != exp {
            size_ok = false;
            println!("  SIZE HOLE period {} len {} expected {}", p, sig.len(), exp);
        }
        let ok = kes_verify::<L>(&root, depth, p, msg, &sig);
        let tamper_refused = !kes_verify::<L>(&root, depth, p, b"tampered header", &sig);
        let q = (p + 1) % periods;
        let wrong_period_refused = !kes_verify::<L>(&root, depth, q, msg, &sig);
        if !ok || !tamper_refused || !wrong_period_refused {
            all_ok = false;
            println!(
                "  HOLE period {} verify {} tamper_refused {} wrong_period_refused {}",
                p, ok, tamper_refused, wrong_period_refused
            );
        }
    }
    println!(
        "  swept {} periods, all_sizes_exact {}, all_verify_and_reject {}",
        periods, size_ok, all_ok
    );
    all_ok = all_ok && size_ok;

    let sig = kes_sign::<L>(&master, depth, 0, msg);
    let n = 400u32;
    let mut times = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let t0 = std::time::Instant::now();
        let _ = kes_verify::<L>(&root, depth, 0, msg, &sig);
        times.push(t0.elapsed().as_nanos());
    }
    times.sort_unstable();
    let median_us = times[(n / 2) as usize] as f64 / 1000.0;

    println!(
        "{} Sum{}  sig_bytes {}  expected {}  match {}  verify_all {}  verify_median_us {:.1}",
        L::name(),
        depth,
        sig0,
        exp,
        sig0 == exp,
        all_ok,
        median_us
    );

    let m = median_of(16, || {
        let _ = subtree_vk::<L>(&master, depth);
    });
    let (leaf_pk, leaf_sk) = L::keygen(&master);
    let g = median_of(64, || {
        let _ = L::keygen(&master);
    });
    let s = median_of(64, || {
        let _ = L::sign(&leaf_sk, msg);
    });
    let _ = leaf_pk;
    println!(
        "  full_tree_keygen_ms {:.3}  leaf_keygen_us {:.1}  leaf_sign_us {:.1}",
        m / 1_000_000.0,
        g / 1000.0,
        s / 1000.0
    );
}

fn median_of<F: FnMut()>(n: usize, mut f: F) -> f64 {
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = std::time::Instant::now();
        f();
        times.push(t0.elapsed().as_nanos());
    }
    times.sort_unstable();
    times[n / 2] as f64
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn emit_cases<L: Leaf>(depth: u32, out: &mut Vec<String>) {
    let master = [42u8; 32];
    let root = subtree_vk::<L>(&master, depth);
    let root_hex = hex(&root);
    let msg = b"cardano block header body under a post quantum KES leaf";
    let msg_hex = hex(msg);
    let periods = 1u32 << depth;
    let probe = [0u32, 1, periods / 2 - 1, periods / 2, periods - 1];
    for &p in probe.iter() {
        let sig = kes_sign::<L>(&master, depth, p, msg);
        let q = (p + 1) % periods;
        out.push(format!(
            "    {{\"scheme\":\"{}\",\"depth\":{},\"period\":{},\"root_vk_hex\":\"{}\",\"message_hex\":\"{}\",\"signature_hex\":\"{}\",\"verify_period\":{},\"expected\":true}}",
            L::name(), depth, p, root_hex, msg_hex, hex(&sig), p
        ));
        out.push(format!(
            "    {{\"scheme\":\"{}\",\"depth\":{},\"period\":{},\"root_vk_hex\":\"{}\",\"message_hex\":\"{}\",\"signature_hex\":\"{}\",\"verify_period\":{},\"expected\":false,\"reason\":\"wrong period\"}}",
            L::name(), depth, p, root_hex, msg_hex, hex(&sig), q
        ));
        let tmsg = hex(b"tampered header");
        out.push(format!(
            "    {{\"scheme\":\"{}\",\"depth\":{},\"period\":{},\"root_vk_hex\":\"{}\",\"message_hex\":\"{}\",\"signature_hex\":\"{}\",\"verify_period\":{},\"expected\":false,\"reason\":\"modified message\"}}",
            L::name(), depth, p, root_hex, tmsg, hex(&sig), p
        ));
    }
}

fn emit_vectors() {
    let mut cases = Vec::new();
    emit_cases::<Ed25519Leaf>(6, &mut cases);
    emit_cases::<MlDsa44Leaf>(6, &mut cases);
    let body = format!(
        "{{\n  \"construction\":\"Cardano Sum6KES, Blake2b_256 internal nodes\",\n  \"leaf_schemes\":[\"Ed25519 anchor\",\"ML-DSA-44 FIPS 204\"],\n  \"master_seed_hex\":\"{}\",\n  \"sign_randomness_note\":\"ML-DSA leaf signed with a fixed test randomness so cases are reproducible\",\n  \"cases\":[\n{}\n  ]\n}}\n",
        hex(&[42u8; 32]),
        cases.join(",\n")
    );
    std::fs::write("vectors.json", body).expect("write vectors.json");
    println!("wrote vectors.json with {} cases", cases.len());
}

fn main() {
    if std::env::args().any(|a| a == "vectors") {
        emit_vectors();
        return;
    }
    println!("Cardano MMM Sum KES reference, leaf swap measurement");
    println!(
        "  Ed25519   pk {} sig {}",
        Ed25519Leaf::PK_LEN,
        Ed25519Leaf::SIG_LEN
    );
    println!(
        "  ML-DSA-44 pk {} sig {}",
        MlDsa44Leaf::PK_LEN,
        MlDsa44Leaf::SIG_LEN
    );
    println!();
    run::<Ed25519Leaf>(6);
    run::<MlDsa44Leaf>(6);
}
