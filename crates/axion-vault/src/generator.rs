//! CSPRNG password & memorable passphrase generator with entropy scoring.

use rand::RngCore;
use serde::{Deserialize, Serialize};

const LOWER_ALL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER_ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT_ALL: &[u8] = b"0123456789";

const LOWER_CLEAR: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER_CLEAR: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGIT_CLEAR: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 22,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".into(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthTier {
    Weak,
    Fair,
    Good,
    Strong,
    VaultGrade,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordStrength {
    pub entropy_bits: f64,
    pub score: u8,
    pub tier: StrengthTier,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub strength: PasswordStrength,
}

fn draw_uniform(rng: &mut rand::rngs::OsRng, bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let bound_u32 = bound as u32;
    let cap = u32::MAX - (u32::MAX % bound_u32);
    loop {
        let mut b = [0u8; 4];
        rng.fill_bytes(&mut b);
        let v = u32::from_le_bytes(b);
        if v < cap {
            return (v % bound_u32) as usize;
        }
    }
}

pub fn generate_password(opts: &PasswordOptions) -> GeneratedSecret {
    let len = opts.length.clamp(8, 128);
    let mut sets: Vec<&[u8]> = Vec::new();
    if opts.lowercase {
        sets.push(if opts.exclude_ambiguous {
            LOWER_CLEAR
        } else {
            LOWER_ALL
        });
    }
    if opts.uppercase {
        sets.push(if opts.exclude_ambiguous {
            UPPER_CLEAR
        } else {
            UPPER_ALL
        });
    }
    if opts.digits {
        sets.push(if opts.exclude_ambiguous {
            DIGIT_CLEAR
        } else {
            DIGIT_ALL
        });
    }
    if opts.symbols {
        sets.push(SYMBOLS);
    }
    if sets.is_empty() {
        sets.push(LOWER_CLEAR);
        sets.push(UPPER_CLEAR);
        sets.push(DIGIT_CLEAR);
    }

    let pool: Vec<u8> = sets.iter().flat_map(|s| s.iter().copied()).collect();
    let mut rng = rand::rngs::OsRng;
    let mut out: Vec<u8> = (0..len)
        .map(|_| pool[draw_uniform(&mut rng, pool.len())])
        .collect();

    // Guarantee at least one character from each selected class at distinct random indices.
    let mut used = Vec::with_capacity(sets.len());
    for set in &sets {
        if used.len() >= len {
            break;
        }
        loop {
            let pos = draw_uniform(&mut rng, len);
            if !used.contains(&pos) {
                used.push(pos);
                out[pos] = set[draw_uniform(&mut rng, set.len())];
                break;
            }
        }
    }

    let value = String::from_utf8(out).expect("ASCII charset");
    let strength = score_password(&value);
    GeneratedSecret { value, strength }
}

pub fn generate_passphrase(opts: &PassphraseOptions) -> GeneratedSecret {
    let count = opts.words.clamp(3, 12);
    let mut rng = rand::rngs::OsRng;
    let num_slot = if opts.include_number {
        Some(draw_uniform(&mut rng, count))
    } else {
        None
    };

    let mut chosen = Vec::with_capacity(count);
    for i in 0..count {
        let base = WORDLIST[draw_uniform(&mut rng, WORDLIST.len())];
        let mut word = if opts.capitalize {
            let mut chars = base.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        } else {
            base.to_string()
        };
        if num_slot == Some(i) {
            let n = draw_uniform(&mut rng, 90) + 10;
            word.push_str(&n.to_string());
        }
        chosen.push(word);
    }

    let sep = if opts.separator.is_empty() {
        "-"
    } else {
        opts.separator.as_str()
    };
    let value = chosen.join(sep);
    let mut bits = (count as f64) * (WORDLIST.len() as f64).log2();
    if opts.include_number {
        bits += (90.0_f64).log2();
    }
    let strength = strength_from_entropy(bits);
    GeneratedSecret { value, strength }
}

pub fn score_password(pw: &str) -> PasswordStrength {
    if pw.is_empty() {
        return PasswordStrength {
            entropy_bits: 0.0,
            score: 0,
            tier: StrengthTier::Weak,
        };
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for ch in pw.chars() {
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }
    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 32;
    }
    if pool == 0 {
        pool = 26;
    }

    // Penalize obvious low-diversity patterns (repeated chars or tiny unique set).
    let unique: std::collections::HashSet<char> = pw.chars().collect();
    let len = pw.chars().count() as f64;
    let diversity = (unique.len() as f64 / len.max(1.0)).clamp(0.25, 1.0);
    let mut bits = len * (pool as f64).log2() * (0.55 + 0.45 * diversity);

    let lower = pw.to_ascii_lowercase();
    if COMMON_WEAK.contains(&lower.as_str()) {
        bits = bits.min(18.0);
    }

    strength_from_entropy(bits)
}

fn strength_from_entropy(bits: f64) -> PasswordStrength {
    let score = ((bits / 110.0) * 100.0).round().clamp(0.0, 100.0) as u8;
    let tier = match bits as u32 {
        0..=39 => StrengthTier::Weak,
        40..=59 => StrengthTier::Fair,
        60..=79 => StrengthTier::Good,
        80..=104 => StrengthTier::Strong,
        _ => StrengthTier::VaultGrade,
    };
    PasswordStrength {
        entropy_bits: (bits * 10.0).round() / 10.0,
        score,
        tier,
    }
}

const COMMON_WEAK: &[&str] = &[
    "password",
    "123456",
    "12345678",
    "qwerty",
    "letmein",
    "admin",
    "welcome",
    "password123",
    "iloveyou",
    "abc123",
    "monkey",
    "dragon",
    "passw0rd",
];

// 256 crisp, memorable, unambiguous English words (8 bits of entropy per word).
const WORDLIST: &[&str] = &[
    "aether", "agate", "alder", "alpine", "amber", "anchor", "anise", "apex", "arbor", "arc",
    "arctic", "argon", "arrow", "aspen", "aster", "atlas", "aurora", "autumn", "axiom", "azure",
    "badger", "bamboo", "basalt", "beacon", "birch", "bison", "blade", "blaze", "bloom", "boulder",
    "breeze", "bridge", "bronze", "brook", "canyon", "carbon", "cedar", "celeste", "chalice", "chasm",
    "cinder", "cipher", "citadel", "citrine", "cliff", "cloud", "clover", "cobalt", "comet", "compass",
    "condor", "copper", "coral", "corona", "cosmos", "crater", "crest", "crimson", "crown", "crystal",
    "current", "cypress", "dagger", "dawn", "delta", "desert", "diadem", "dipole", "dusk", "dynamo",
    "eagle", "echo", "eclipse", "ember", "emerald", "epoch", "equinox", "ermine", "falcon", "fathom",
    "ferrite", "fjord", "flame", "flint", "flora", "flux", "forest", "forge", "fossil", "frost",
    "galaxy", "garnet", "geyser", "glacier", "gleam", "glint", "granite", "graviton", "grove", "harbor",
    "harvest", "haven", "hawk", "hazel", "hearth", "helium", "heron", "horizon", "hydra", "ibis",
    "icicle", "indigo", "ingot", "ion", "iris", "iron", "island", "ivory", "jade", "jaguar",
    "jasper", "jet", "juniper", "kelp", "kestrel", "keystone", "kinetic", "krypton", "lagoon", "lancer",
    "lantern", "lapis", "larch", "lark", "laser", "lattice", "laurel", "lava", "lepton", "lichen",
    "linen", "lotus", "lunar", "lynx", "magma", "magnet", "maple", "marble", "marsh", "matrix",
    "meadow", "mercury", "mesa", "meteor", "mica", "mirage", "monarch", "monolith", "moss", "myrtle",
    "nebula", "nectar", "neon", "nexus", "nickel", "nimbus", "nocturne", "north", "nova", "oak",
    "oasis", "obelisk", "obsidian", "ocean", "ochre", "olive", "omega", "onyx", "opal", "orbit",
    "orchid", "orion", "osprey", "otter", "oxide", "paladin", "panther", "paragon", "pebble", "pelican",
    "pendulum", "peregrine", "petal", "phantom", "phoenix", "photon", "pine", "pinnacle", "pioneer", "planet",
    "plasma", "plover", "polar", "poplar", "prism", "proton", "pulsar", "quartz", "quasar", "quiver",
    "radium", "rapids", "raven", "reef", "relic", "ridge", "ripple", "river", "robin", "ruby",
    "sable", "saffron", "sage", "sapphire", "saturn", "scarlet", "scepter", "sequoia", "shadow", "shale",
    "shield", "sierra", "signal", "silica", "silver", "solaris", "solstice", "sonar", "spark", "spectra",
    "spruce", "starling", "stellar", "summit", "tempest", "thistle", "timber", "titan", "topaz", "torus",
    "trident", "tundra", "umber", "valkyrie", "vector", "velvet", "veridian", "vertex", "vesper", "vortex",
    "walnut", "warden", "willow", "winter", "wren", "xenon", "yarrow", "zephyr", "zenith", "zircon",
];
