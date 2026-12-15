// Added in the AlpaGit/zword fork. See "About this fork" in README.md.
//! AES byte transforms shared by the ARM and Intel reference evaluators.
//! The caller decides when to XOR the key.

const fn aes_field_product(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0;
    while right != 0 {
        if right & 1 != 0 {
            product ^= left;
        }
        let high = left & 0x80 != 0;
        left <<= 1;
        if high {
            left ^= 0x1b;
        }
        right >>= 1;
    }
    product
}

const fn aes_substitution_tables() -> ([u8; 256], [u8; 256]) {
    let mut forward = [0; 256];
    let mut inverse = [0; 256];
    let mut index = 0;
    while index < 256 {
        // In GF(2^8), x^254 gives the inverse for nonzero x and
        // maps zero to zero here. The affine step is FIPS 197 SubBytes.
        let mut base = index as u8;
        let mut exponent = 254;
        let mut value = 1;
        while exponent != 0 {
            if exponent & 1 != 0 {
                value = aes_field_product(value, base);
            }
            base = aes_field_product(base, base);
            exponent >>= 1;
        }
        let mapped = value
            ^ value.rotate_left(1)
            ^ value.rotate_left(2)
            ^ value.rotate_left(3)
            ^ value.rotate_left(4)
            ^ 0x63;
        forward[index] = mapped;
        inverse[mapped as usize] = index as u8;
        index += 1;
    }
    (forward, inverse)
}

pub(crate) fn aes_shift_sub(state: [u8; 16], inverse: bool) -> [u8; 16] {
    let table = if inverse { &S_BOXES.1 } else { &S_BOXES.0 };
    std::array::from_fn(|index| {
        let row = index % 4;
        let column = index / 4;
        let source_column = if inverse {
            column + 4 - row
        } else {
            column + row
        };
        table[usize::from(state[4 * (source_column % 4) + row])]
    })
}

pub(crate) fn aes_mix_columns(state: [u8; 16], inverse: bool) -> [u8; 16] {
    let coefficients = if inverse {
        [14, 11, 13, 9]
    } else {
        [2, 3, 1, 1]
    };
    std::array::from_fn(|index| {
        let row = index % 4;
        let column = index / 4;
        coefficients
            .into_iter()
            .enumerate()
            .fold(0, |value, (term, coefficient)| {
                value ^ aes_field_product(state[4 * column + (row + term) % 4], coefficient)
            })
    })
}

pub(crate) const S_BOXES: ([u8; 256], [u8; 256]) = aes_substitution_tables();
