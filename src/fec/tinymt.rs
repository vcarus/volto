//! TinyMT32, the generator the coefficients of RFC 8681 are drawn from, as RFC 8682 section 2.1
//! gives it: `tinymt32_init` and `tinymt32_generate_uint32` with the three parameters that section
//! fixes, and `tinymt32_rand256` of RFC 8681 section 3.5.

/// `TINYMT32_MAT1_PARAM`.
const MAT1: u32 = 0x8f70_11ee;
/// `TINYMT32_MAT2_PARAM`.
const MAT2: u32 = 0xfc78_ff1f;
/// `TINYMT32_TMAT_PARAM`.
const TMAT: u32 = 0x3793_fdff;

const SH0: u32 = 1;
const SH1: u32 = 10;
const SH8: u32 = 8;
const MASK: u32 = 0x7fff_ffff;

/// The 127-bit state of `tinymt32_t`. The parameters it also carries in C are the constants above.
pub(super) struct TinyMt32 {
    status: [u32; 4],
}

impl TinyMt32 {
    /// `tinymt32_init`.
    pub(super) fn new(seed: u32) -> Self {
        let mut status = [seed, MAT1, MAT2, TMAT];
        for i in 1..8 {
            let previous = status[(i - 1) & 3];
            let i32 = u32::try_from(i).expect("below 8");
            status[i & 3] ^=
                i32.wrapping_add(1_812_433_253_u32.wrapping_mul(previous ^ (previous >> 30)));
        }
        let mut generator = Self { status };
        for _ in 0..8 {
            generator.next_state();
        }
        generator
    }

    /// `tinymt32_generate_uint32`.
    pub(super) fn generate_uint32(&mut self) -> u32 {
        self.next_state();
        self.temper()
    }

    /// `tinymt32_rand256`: the low 8 bits of the next output.
    pub(super) fn rand256(&mut self) -> u8 {
        self.generate_uint32().to_le_bytes()[0]
    }

    /// `tinymt32_next_state`.
    fn next_state(&mut self) {
        let s = &mut self.status;
        let mut y = s[3];
        let mut x = (s[0] & MASK) ^ s[1] ^ s[2];
        x ^= x << SH0;
        y ^= (y >> SH0) ^ x;
        s[0] = s[1];
        s[1] = s[2];
        s[2] = x ^ (y << SH1);
        s[3] = y;
        if y & 1 != 0 {
            s[1] ^= MAT1;
            s[2] ^= MAT2;
        }
    }

    /// `tinymt32_temper`.
    fn temper(&self) -> u32 {
        let s = &self.status;
        let t1 = s[0].wrapping_add(s[2] >> SH8);
        let t0 = s[3] ^ t1;
        if t1 & 1 != 0 { t0 ^ TMAT } else { t0 }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// RFC 8682 section 2.3, Figure 2: the first 50 outputs for the seed 1.
    const GENERATE_UINT32_SEED_1: [u32; 50] = [
        2545341989, 981918433, 3715302833, 2387538352, 3591001365, //
        3820442102, 2114400566, 2196103051, 2783359912, 764534509, //
        643179475, 1822416315, 881558334, 4207026366, 3690273640, //
        3240535687, 2921447122, 3984931427, 4092394160, 44209675, //
        2188315343, 2908663843, 1834519336, 3774670961, 3019990707, //
        4065554902, 1239765502, 4035716197, 3412127188, 552822483, //
        161364450, 353727785, 140085994, 149132008, 2547770827, //
        4064042525, 4078297538, 2057335507, 622384752, 2041665899, //
        2193913817, 1080849512, 33160901, 662956935, 642999063, //
        3384709977, 1723175122, 3866752252, 521822317, 2292524454, //
    ];

    /// RFC 8681 appendix A, Figure 9: the first 50 values of `tinymt32_rand256` for the seed 1.
    pub(in crate::fec) const RAND256_SEED_1: [u8; 50] = [
        37, 225, 177, 176, 21, //
        246, 54, 139, 168, 237, //
        211, 187, 62, 190, 104, //
        135, 210, 99, 176, 11, //
        207, 35, 40, 113, 179, //
        214, 254, 101, 212, 211, //
        226, 41, 234, 232, 203, //
        29, 194, 211, 112, 107, //
        217, 104, 197, 135, 23, //
        89, 210, 252, 109, 166, //
    ];

    #[test]
    fn the_first_50_outputs_for_the_seed_1_are_those_of_rfc_8682() {
        let mut generator = TinyMt32::new(1);
        let outputs: Vec<u32> = (0..50).map(|_| generator.generate_uint32()).collect();
        assert_eq!(outputs, GENERATE_UINT32_SEED_1);
    }

    #[test]
    fn the_first_50_bytes_for_the_seed_1_are_those_of_rfc_8681() {
        let mut generator = TinyMt32::new(1);
        let outputs: Vec<u8> = (0..50).map(|_| generator.rand256()).collect();
        assert_eq!(outputs, RAND256_SEED_1);
    }
}
