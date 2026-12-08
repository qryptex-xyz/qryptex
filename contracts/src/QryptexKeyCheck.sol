// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title QryptexKeyCheck
/// @notice Shape checks for a Qryptex key bundle: ML-KEM-768 public key (1184 bytes, FIPS 203) followed by an
///         X25519 public key (32 bytes). The ML-KEM part must pass the FIPS 203 section 7.2 modulus check:
///         its first 1152 bytes hold 768 coefficients packed 12 bits each (little-endian pairs in 3 bytes),
///         and every coefficient must be below q = 3329. The same rule runs in the browser
///         (src/lib/crypto/hybrid.ts mlkemPublicKeyValid) and is checked against NIST's vectors there.
///         Nothing here decrypts or verifies anything: ML-KEM never runs on chain.
library QryptexKeyCheck {
    uint256 internal constant MLKEM_PK_BYTES = 1184;
    uint256 internal constant X25519_BYTES = 32;
    uint256 internal constant BUNDLE_BYTES = 1216;
    uint256 internal constant ENCODED_BYTES = 1152; // 384 groups of 3 bytes = 768 coefficients
    uint256 internal constant Q = 3329;

    /// @return ok true when every coefficient of the ML-KEM-768 key is < 3329.
    function mlkemModulusOk(bytes calldata bundle) internal pure returns (bool ok) {
        if (bundle.length < MLKEM_PK_BYTES) return false;
        ok = true;
        assembly ("memory-safe") {
            let base := bundle.offset
            // 48 rounds of 24 bytes (8 groups of 3 bytes, 16 coefficients) read from one 32-byte word.
            for { let off := 0 } lt(off, 1152) { off := add(off, 24) } {
                let w := calldataload(add(base, off))
                for { let g := 0 } lt(g, 24) { g := add(g, 3) } {
                    let b0 := byte(g, w)
                    let b1 := byte(add(g, 1), w)
                    let b2 := byte(add(g, 2), w)
                    let d1 := or(b0, shl(8, and(b1, 0x0f)))
                    let d2 := or(shr(4, b1), shl(4, b2))
                    if or(iszero(lt(d1, 3329)), iszero(lt(d2, 3329))) {
                        ok := 0
                        off := 1152
                        g := 24
                    }
                }
            }
        }
    }

    /// @return zero true when the X25519 half is all zero bytes.
    function x25519Zero(bytes calldata bundle) internal pure returns (bool zero) {
        if (bundle.length != BUNDLE_BYTES) return true;
        bytes32 x;
        assembly ("memory-safe") {
            x := calldataload(add(bundle.offset, 1184))
        }
        zero = x == bytes32(0);
    }
}
