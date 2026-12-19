// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QRAC LMS claim verifier, claims with lengths (DRAFT for EIP-8141 as of EIPs master d2bd6d42, 18 Dec 2026,
///        planned for hegota-devnet-1; not deployed)
/// @notice Verifies one LMS signature (RFC 8554, SHA-256 with 32-byte hashes) inside an EIP-8141 PROOF frame. The protocol
///         calls it in pure context with the resolved claim followed by the proof:
///             k (1 byte) || m (1 byte) || key (k bytes) || msg (m bytes) || proof,
///             proof = LMS public key (56 bytes) || LMS signature,
///         where a zero msg of 32 or 40 bytes in the frame has already been replaced by the transaction's signature hash
///         of that length. The claim holds if and only if the call does not revert. It reverts unless:
///           - k is 32 and m is 32 or 40, and the proof is exactly one public key and one signature of that parameter
///             set (no extra bytes);
///           - key == keccak256(publicKey || u32str(q)): the claim names the one-time key q it was made with, so an
///             account can require a specific leaf;
///           - the signature is valid over the claim message of its length:
///               m = 32: keccak256("QRAC.FrameClaim.v1") || msg   (the same bytes QRACLMSClaimVerifier checks)
///               m = 40: keccak256("QRAC.FrameClaim.v2") || msg   (a new domain for the 40-byte signature hash)
///         There are no functions: every call reaches the fallback, so no calldata (whatever its first 4 bytes) can
///         take another code path and return without verifying.
///         Gas: about 47,000 + 291 per Winternitz chain step, so 187k to 208k for a typical H10/W4 signature and at
///         most about 335k (990 steps); the frame's limit is signed before the digest is known, so budget the worst
///         case or re-sign with the next key.
/// @dev    Pure context rules of EIP-8141: no storage, no CALL; only STATICCALL to the SHA-256 precompile (0x02).
///         The LMS core is the one of QRACLMSClaimVerifier (deployed contracts are not edited; this is a separate
///         contract). QRAC.Authorization.v1, QRAC.FrameTx.v1 and the meaning of QRAC.FrameClaim.v1 are untouched.
contract QRACLMSClaimVerifierV2 {
    uint256 private constant N = 32;

    uint256 private constant D_PBLC = 0x8080;
    uint256 private constant D_MESG = 0x8181;
    uint256 private constant D_LEAF = 0x8282;
    uint256 private constant D_INTR = 0x8383;

    /// Claim messages: keccak256(domain) || msg, with the domain chosen by the length of msg.
    bytes32 private constant CLAIM_DOMAIN_32 = keccak256("QRAC.FrameClaim.v1");
    bytes32 private constant CLAIM_DOMAIN_40 = keccak256("QRAC.FrameClaim.v2");

    fallback() external {
        if (msg.data.length < 2) revert();
        uint256 m = uint8(msg.data[1]);
        if (uint8(msg.data[0]) != 32 || (m != 32 && m != 40)) revert();
        uint256 pkOff = 34 + m;
        if (msg.data.length < pkOff + 56) revert();
        bytes calldata publicKey = msg.data[pkOff:pkOff + 56];
        bytes calldata signature = msg.data[pkOff + 56:];
        (bool ok, uint256 cfg) = _parse(publicKey, signature);
        if (!ok) revert();
        if (keccak256(abi.encodePacked(publicKey, bytes4(signature[0:4]))) != bytes32(msg.data[2:34])) revert();
        if (!_verifyParsed(publicKey, msg.data[34:pkOff], signature, cfg)) revert();
    }

    // ---------------------------------------------------------------------
    // Parameter sets. cfg packs: h (bits 0-7) | w (8-15) | p (16-31) | ls (32-39)
    // ---------------------------------------------------------------------

    function _treeHeight(uint256 lmsType) private pure returns (uint256) {
        if (lmsType >= 5 && lmsType <= 9) return 5 * (lmsType - 4);
        return 0;
    }

    function _otsParams(uint256 otsType) private pure returns (uint256 w, uint256 p, uint256 ls) {
        if (otsType == 1) return (1, 265, 7);
        if (otsType == 2) return (2, 133, 6);
        if (otsType == 3) return (4, 67, 4);
        if (otsType == 4) return (8, 34, 0);
        return (0, 0, 0);
    }

    function _parse(bytes calldata publicKey, bytes calldata signature) private pure returns (bool, uint256) {
        if (publicKey.length != 56) return (false, 0);
        uint256 lmsType = uint32(bytes4(publicKey[0:4]));
        uint256 otsType = uint32(bytes4(publicKey[4:8]));
        uint256 h = _treeHeight(lmsType);
        (uint256 w, uint256 p, uint256 ls) = _otsParams(otsType);
        if (h == 0 || w == 0) return (false, 0);

        uint256 otsEnd = 8 + N * (p + 1); // end of the LM-OTS signature inside `signature`
        if (signature.length != otsEnd + 4 + N * h) return (false, 0); // exact length: no trailing bytes
        if (uint32(bytes4(signature[0:4])) >> h != 0) return (false, 0); // leaf index q < 2^h
        if (uint32(bytes4(signature[4:8])) != otsType) return (false, 0);
        if (uint32(bytes4(signature[otsEnd:otsEnd + 4])) != lmsType) return (false, 0);
        return (true, h | (w << 8) | (p << 16) | (ls << 32));
    }

    function _verifyParsed(bytes calldata publicKey, bytes calldata m, bytes calldata signature, uint256 cfg)
        private
        view
        returns (bool)
    {
        bytes32 root = bytes32(publicKey[24:56]);
        bytes32 Iq = bytes32(publicKey[8:24]) | bytes32(uint256(uint32(bytes4(signature[0:4]))) << 96);
        uint256 sigOff;
        assembly {
            sigOff := signature.offset
        }
        bytes32 kc;
        {
            uint256 S = _digestWithChecksum(Iq, cfg, bytes32(signature[8:40]), m);
            kc = _otsCandidate(Iq, cfg, S, sigOff + 8);
        }
        uint256 pathOff = sigOff + 12 + N * (((cfg >> 16) & 0xffff) + 1);
        return _merkleRoot(Iq, cfg, kc, pathOff) == root;
    }

    /// S = Q || u16str(Cksm(Q)), Q = H(I || u32str(q) || u16str(D_MESG) || C || keccak256(domain) || m), m of 32 or
    /// 40 bytes (checked by the fallback).
    function _digestWithChecksum(bytes32 Iq, uint256 cfg, bytes32 C, bytes calldata m) private view returns (uint256 S) {
        bytes32 domain = m.length == 40 ? CLAIM_DOMAIN_40 : CLAIM_DOMAIN_32;
        assembly {
            function coef(buf, i, w) -> c {
                let shift := sub(8, add(mul(w, mod(i, div(8, w))), w))
                c := and(shr(shift, byte(0, mload(add(buf, shr(3, mul(i, w)))))), sub(shl(w, 1), 1))
            }

            S := mload(0x40)
            mstore(S, or(Iq, shl(80, D_MESG)))
            mstore(add(S, 22), C)
            mstore(add(S, 54), domain)
            calldatacopy(add(S, 86), m.offset, m.length)
            if iszero(staticcall(gas(), 0x02, S, add(86, m.length), S, 0x20)) { revert(0, 0) }

            let w := and(shr(8, cfg), 0xff)
            let sum := 0
            for { let i := 0 } lt(i, div(256, w)) { i := add(i, 1) } {
                sum := add(sum, sub(sub(shl(w, 1), 1), coef(S, i, w)))
            }
            sum := and(shl(and(shr(32, cfg), 0xff), sum), 0xffff)
            mstore8(add(S, 32), shr(8, sum))
            mstore8(add(S, 33), and(sum, 0xff))
            mstore(0x40, add(S, 0xa0))
        }
    }

    /// Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1]), z[i] = chain(y[i]) from a_i to 2^w - 1.
    function _otsCandidate(bytes32 Iq, uint256 cfg, uint256 S, uint256 cyOff) private view returns (bytes32 kc) {
        assembly {
            function step(buf, sPtr, yOff, prefixIq, idx) -> z {
                let w := mload(add(buf, 0x40))
                let start := and(
                    shr(sub(8, add(mul(w, mod(idx, div(8, w))), w)), byte(0, mload(add(sPtr, shr(3, mul(idx, w)))))),
                    sub(shl(w, 1), 1)
                )
                mstore(buf, or(prefixIq, shl(80, idx)))
                mstore(add(buf, 23), calldataload(add(yOff, shl(5, add(idx, 1)))))
                for { let j := start } lt(j, sub(shl(w, 1), 1)) { j := add(j, 1) } {
                    mstore8(add(buf, 22), j)
                    if iszero(staticcall(gas(), 0x02, buf, 55, add(buf, 23), 0x20)) { revert(0, 0) }
                }
                z := mload(add(buf, 23))
            }

            let m := mload(0x40)
            mstore(add(m, 0x40), and(shr(8, cfg), 0xff)) // w
            let kend := add(m, add(118, shl(5, and(shr(16, cfg), 0xffff)))) // m + 96 + 22 + 32p
            mstore(0x40, add(kend, 0x20))
            mstore(add(m, 0x60), or(Iq, shl(80, D_PBLC)))
            let i := 0
            for { let o := add(m, 118) } lt(o, kend) { o := add(o, 0x20) } {
                mstore(o, step(m, S, cyOff, Iq, i))
                i := add(i, 1)
            }
            if iszero(staticcall(gas(), 0x02, add(m, 0x60), sub(kend, add(m, 0x60)), 0x00, 0x20)) { revert(0, 0) }
            kc := mload(0x00)
        }
    }

    /// Root from the leaf candidate and the authentication path (RFC 8554 Algorithm 6a).
    function _merkleRoot(bytes32 Iq, uint256 cfg, bytes32 kc, uint256 pathOff) private view returns (bytes32 tmp) {
        assembly {
            let I := and(Iq, not(sub(shl(128, 1), 1)))
            let h := and(cfg, 0xff)
            let node := add(shl(h, 1), and(shr(96, Iq), 0xffffffff))
            let mm := mload(0x40)
            mstore(mm, or(I, or(shl(96, node), shl(80, D_LEAF))))
            mstore(add(mm, 22), kc)
            if iszero(staticcall(gas(), 0x02, mm, 54, 0x00, 0x20)) { revert(0, 0) }
            tmp := mload(0x00)
            for { let i := 0 } gt(node, 1) { i := add(i, 1) } {
                let sibling := calldataload(add(pathOff, shl(5, i)))
                let parent := shr(1, node)
                mstore(mm, or(I, or(shl(96, parent), shl(80, D_INTR))))
                switch and(node, 1)
                case 1 {
                    mstore(add(mm, 22), sibling)
                    mstore(add(mm, 54), tmp)
                }
                default {
                    mstore(add(mm, 22), tmp)
                    mstore(add(mm, 54), sibling)
                }
                if iszero(staticcall(gas(), 0x02, mm, 86, 0x00, 0x20)) { revert(0, 0) }
                tmp := mload(0x00)
                node := parent
            }
        }
    }
}
