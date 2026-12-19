// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QRAC proof account V2, core logic (DRAFT for EIP-8141 as of EIPs master d2bd6d42 with the open PR 12932,
///        planned for hegota-devnet-1; not deployed)
/// @notice The account of ../QRACProofAccountCore.sol (hegota-devnet-0) for the claim format of EIPs PR 12931:
///
///         - A claim states its own lengths, k || m || key || msg, and HASCLAIM reads the whole claim from memory. A zero
///           msg of 32 or 40 bytes stands for the transaction's signature hash of that length (SHAKE256, 40 bytes; the
///           32-byte hash is its first part), so the account never reads the hash itself (TXPARAM 0x08 is gone).
///         - leanSPHINCS uses the 160-bit set of PR 12932: a 40-byte public key, kept in two slots, and the protocol claim
///           0x28 || 0x28 || public key || 40 zero bytes (a signature over the 40-byte hash).
///         - LMS: each account chooses at creation, once, which signature hash its one-time keys sign: the 32-byte hash
///           (QRAC.FrameClaim.v1 over it, claim 0x20 || 0x20 || claim key || 32 zero bytes) or the full 40-byte hash
///           (QRAC.FrameClaim.v2, claim 0x20 || 0x28 || claim key || 40 zero bytes). The account accepts only its own
///           form, so its security is that of the form it chose; 40 is recommended. QRACLMSClaimVerifierV2 checks both.
///
///         Everything else is as in V1: the one-time key window (K = 4 keys per nonce, 1,024 keys, key 1023 reserved for
///         the proof of possession of a new tree), rotateLms(), switchToLeanSphincs(), the trees never installed twice,
///         and the scheme changes only in a SENDER frame of the account to itself. Storage lives in its own ERC-7201
///         namespace (qrac.proofaccount.v2), so an account that moves from V1 code to this one reads nothing V1 left.
///
///         Only for networks without keyed nonces (EIP-8250), where TXPARAM(0x01) is the account nonce: the window
///         (n - epochNonceBase) * 4 assumes one nonce sequence, and with keyed nonces the same one-time key would be
///         accepted under two nonce keys. EIP-8141 at d2bd6d42 requires an empty nonce_keys list. If a later network
///         turns keyed nonces on, validate() must refuse them first.
///
///         An LMS claim costs about 47,000 + 291 gas per Winternitz chain step to verify (187k to 208k typically, at
///         most about 335k), over the public mempool's 100,000 limit: LMS accounts, LMS rotations and an LMS migration
///         need a builder that accepts them, while leanSPHINCS (23,500 gas at the protocol verifier) fits. A frame that
///         installs a key tree writes new slots: give it state gas (about 100,000).
/// @dev    The EIP-8141 instructions (TXPARAM 0xb0, HASCLAIM 0xb4, APPROVE 0xaa) are behind the virtual functions at the
///         end; QRACFrameOpsClientV2 reaches them through the QRACFrameOpsV2 helper. The VERIFY frame data is
///         `validate(uint32 q)`: the signature hash covers it, so q cannot be changed. Deploy with the full init code
///         (a bare clone would have no scheme and approve nothing).
abstract contract QRACProofAccountCoreV2 {
    uint256 public constant LEAVES_PER_NONCE = 4;
    uint256 public constant CAPACITY = 1024;
    /// The one-time key a new tree signs with in its installing transaction; never accepted by validate().
    uint32 public constant POSSESSION_KEY = 1023;
    address public constant LEANSPHINCS_VERIFIER = address(0x81a3); // EIP-8141 (provisional devnet assignment)
    uint8 public constant SCHEME_NONE = 0;
    uint8 public constant SCHEME_LMS = 1;
    uint8 public constant SCHEME_LEANSPHINCS = 2;
    /// leanSPHINCS:160-v1 public key (PK.seed || PK.root, 20 bytes each), EIPs PR 12932.
    uint256 public constant LEAN_KEY_BYTES = 40;
    uint256 internal constant APPROVE_EXECUTION_AND_PAYMENT = 0x3;
    /// LMS_SHA256_M32_H10 || LMOTS_SHA256_N32_W4: the only parameter set this account accepts (CAPACITY assumes H10).
    bytes8 internal constant LMS_H10_W4 = 0x0000000600000003;

    address public immutable lmsClaimVerifier;

    /// @custom:storage-location erc7201:qrac.proofaccount.v2
    struct AccountStorage {
        uint8 scheme;
        /// Length of the signature hash the LMS keys sign: 32 or 40. Set once, when the account is set up.
        uint8 lmsClaimBytes;
        uint64 epoch;
        uint64 epochNonceBase;
        bytes8 leanKeyTail; // bytes 32 to 39 of the leanSPHINCS public key (same slot as the fields above)
        bytes32 leanKeyHead; // bytes 0 to 31
        bytes lmsPublicKey; // 56 bytes: u32 lmsType || u32 otsType || I || root
        /// keccak256 of every LMS public key this account ever installed. A key tree is never installed twice: its used
        /// one-time keys would become valid again under a new epochNonceBase.
        mapping(bytes32 => bool) lmsKeyUsed;
    }

    /// keccak256(abi.encode(uint256(keccak256("qrac.proofaccount.v2")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant STORAGE_LOCATION = 0x03fab52e2707c1948c8066b0cff41feb44059592c6e86d0b778586913e06e100;

    error NotSelf();
    error BadPublicKey();
    error BadClaimBytes();
    error NonceBeforeEpoch();
    error KeyOutsideWindow(uint256 q, uint256 from, uint256 to);
    error KeyTreeExhausted();
    error NoClaim();
    error UnknownScheme();
    error BadVerifier();
    error KeyAlreadyUsed(bytes32 fingerprint);
    error KeyReservedForRotation();
    error NonceOverflow();

    event SchemeChanged(uint8 scheme, uint64 epoch, uint64 epochNonceBase);

    constructor(address lmsClaimVerifier_) {
        if (lmsClaimVerifier_.code.length == 0) revert BadVerifier();
        lmsClaimVerifier = lmsClaimVerifier_;
    }

    function _s() internal pure returns (AccountStorage storage $) {
        assembly {
            $.slot := STORAGE_LOCATION
        }
    }

    // ------------------------------------------------------------------ state

    function scheme() public view returns (uint8) {
        return _s().scheme;
    }

    function epoch() public view returns (uint64) {
        return _s().epoch;
    }

    function epochNonceBase() public view returns (uint64) {
        return _s().epochNonceBase;
    }

    /// @notice 32 or 40: the signature hash this account's LMS keys sign (0 before the account is set up).
    function lmsClaimBytes() public view returns (uint8) {
        return _s().lmsClaimBytes;
    }

    function lmsPublicKey() public view returns (bytes memory) {
        return _s().lmsPublicKey;
    }

    /// @notice The 40-byte leanSPHINCS public key last installed (empty if none ever was).
    function leanPublicKey() public view returns (bytes memory) {
        AccountStorage storage $ = _s();
        if ($.leanKeyHead == bytes32(0) && $.leanKeyTail == bytes8(0)) return "";
        return abi.encodePacked($.leanKeyHead, $.leanKeyTail);
    }

    function lmsKeyUsed(bytes32 fingerprint) public view returns (bool) {
        return _s().lmsKeyUsed[fingerprint];
    }

    // ------------------------------------------------------------------ the VERIFY frame

    /// @notice VERIFY-frame entry point: approves execution and payment only if this transaction carries a valid
    ///         post-quantum claim of the current scheme over its signature hash.
    /// @param q One-time key of the LMS signature (ignored for leanSPHINCS). Signed: it is part of the frame data.
    function validate(uint32 q) external {
        AccountStorage storage $ = _s();
        uint8 current = $.scheme;
        if (current == SCHEME_LMS) {
            uint256 n = _txNonce();
            uint256 base = $.epochNonceBase;
            if (n < base) revert NonceBeforeEpoch();
            uint256 from = (n - base) * LEAVES_PER_NONCE;
            if (from + LEAVES_PER_NONCE > CAPACITY) revert KeyTreeExhausted();
            if (q < from || q >= from + LEAVES_PER_NONCE) revert KeyOutsideWindow(q, from, from + LEAVES_PER_NONCE);
            if (q == POSSESSION_KEY) revert KeyReservedForRotation();
            if (!_hasClaim(lmsClaimVerifier, lmsClaim(claimKey(q), $.lmsClaimBytes))) revert NoClaim();
        } else if (current == SCHEME_LEANSPHINCS) {
            if (!_hasClaim(LEANSPHINCS_VERIFIER, _leanClaim($.leanKeyHead, $.leanKeyTail))) revert NoClaim();
        } else {
            revert UnknownScheme();
        }
        _approve(APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// @notice The claim key QRACLMSClaimVerifierV2 proves for one-time key q of the current LMS key.
    function claimKey(uint32 q) public view returns (bytes32) {
        return keccak256(abi.encodePacked(_s().lmsPublicKey, bytes4(q)));
    }

    /// @notice The claim key of one-time key q of any LMS public key (for the proof of possession of a new tree).
    function claimKeyOf(bytes memory publicKey, uint32 q) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(publicKey, bytes4(q)));
    }

    /// @notice The claim an LMS key proves over this transaction: 0x20 || m || key || m zero bytes (m = 32 or 40).
    function lmsClaim(bytes32 key, uint8 m) public pure returns (bytes memory) {
        if (m != 32 && m != 40) revert BadClaimBytes();
        return abi.encodePacked(uint8(32), m, key, new bytes(m));
    }

    /// @notice The protocol claim of a 40-byte leanSPHINCS key over this transaction: 0x28 || 0x28 || key || 40 zeros.
    function leanClaim(bytes memory leanKey) public pure returns (bytes memory) {
        if (leanKey.length != LEAN_KEY_BYTES) revert BadPublicKey();
        return abi.encodePacked(uint8(40), uint8(40), leanKey, new bytes(40));
    }

    // ------------------------------------------------------------------ scheme changes (SENDER frames to itself)

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    /// @notice New LMS key tree (also the way back from leanSPHINCS). It starts at the next nonce and signs the same
    ///         hash length as before (lmsClaimBytes does not change).
    function rotateLms(bytes calldata newLmsPublicKey) external onlySelf {
        uint8 current = _s().scheme;
        if (current != SCHEME_LMS && current != SCHEME_LEANSPHINCS) revert UnknownScheme();
        _checkNewTree(newLmsPublicKey);
        _requirePossession(newLmsPublicKey);
        _install(newLmsPublicKey, _nextNonce());
        AccountStorage storage $ = _s();
        $.epoch += 1;
        emit SchemeChanged(SCHEME_LMS, $.epoch, $.epochNonceBase);
    }

    /// @notice Accept a protocol leanSPHINCS claim instead of LMS (stateless: no one-time key window). Also the way to
    ///         a new leanSPHINCS key.
    function switchToLeanSphincs(bytes calldata newLeanPublicKey) external onlySelf {
        AccountStorage storage $ = _s();
        if ($.scheme != SCHEME_LMS && $.scheme != SCHEME_LEANSPHINCS) revert UnknownScheme();
        // proof of possession: this transaction also carries a leanSPHINCS claim by the new key over its signature hash
        _requireLeanPossession(newLeanPublicKey);
        _installLean(newLeanPublicKey, $.epochNonceBase);
        emit SchemeChanged(SCHEME_LEANSPHINCS, $.epoch, $.epochNonceBase);
    }

    receive() external payable virtual {}

    // ------------------------------------------------------------------ installing keys

    /// The LMS claim size, set once when the account is set up.
    function _setLmsClaimBytes(uint8 m) internal {
        if (m != 32 && m != 40) revert BadClaimBytes();
        _s().lmsClaimBytes = m;
    }

    /// The only parameter set accepted, and a tree this account never installed: any key tree installed before (the
    /// current one, or one left for leanSPHINCS) would make its used one-time keys valid again in the new epoch.
    function _checkNewTree(bytes memory publicKey) internal view {
        if (publicKey.length != 56 || bytes8(publicKey) != LMS_H10_W4) revert BadPublicKey();
        bytes32 fingerprint = keccak256(publicKey);
        if (_s().lmsKeyUsed[fingerprint]) revert KeyAlreadyUsed(fingerprint);
    }

    /// Proof of possession: the new tree's reserved key signed this same transaction, in this account's claim form.
    function _requirePossession(bytes memory publicKey) internal view {
        if (!_hasClaim(lmsClaimVerifier, lmsClaim(claimKeyOf(publicKey, POSSESSION_KEY), _s().lmsClaimBytes))) {
            revert NoClaim();
        }
    }

    /// Proof of possession of a leanSPHINCS key: its protocol claim over this same transaction's signature hash.
    function _requireLeanPossession(bytes memory leanKey) internal view {
        (bytes32 head, bytes8 tail) = _splitLean(leanKey);
        if (!_hasClaim(LEANSPHINCS_VERIFIER, _leanClaim(head, tail))) revert NoClaim();
    }

    /// Install a 40-byte leanSPHINCS key. Stateless: no one-time key window; `nonceBase` only records where the scheme
    /// started.
    function _installLean(bytes memory leanKey, uint64 nonceBase) internal {
        (bytes32 head, bytes8 tail) = _splitLean(leanKey);
        AccountStorage storage $ = _s();
        $.leanKeyHead = head;
        $.leanKeyTail = tail;
        $.epochNonceBase = nonceBase;
        $.scheme = SCHEME_LEANSPHINCS;
    }

    /// A 40-byte key that is not all zero (EIP-8141 never proves a claim for an all-zero key).
    function _splitLean(bytes memory leanKey) internal pure returns (bytes32 head, bytes8 tail) {
        if (leanKey.length != LEAN_KEY_BYTES) revert BadPublicKey();
        assembly {
            head := mload(add(leanKey, 32))
            tail := and(mload(add(leanKey, 64)), shl(192, 0xffffffffffffffff))
        }
        if (head == bytes32(0) && tail == bytes8(0)) revert BadPublicKey();
    }

    function _leanClaim(bytes32 head, bytes8 tail) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(40), uint8(40), head, tail, new bytes(40));
    }

    /// The account nonce after this transaction's (a new tree starts there). Reverts instead of wrapping.
    function _nextNonce() internal view returns (uint64) {
        uint256 n = _txNonce();
        if (n >= type(uint64).max) revert NonceOverflow();
        return uint64(n + 1);
    }

    /// Install a checked LMS tree, starting at account nonce `nonceBase`. Writes every field it relies on.
    function _install(bytes memory publicKey, uint64 nonceBase) internal {
        AccountStorage storage $ = _s();
        $.lmsKeyUsed[keccak256(publicKey)] = true;
        $.lmsPublicKey = publicKey;
        $.epochNonceBase = nonceBase;
        $.scheme = SCHEME_LMS;
    }

    // ------------------------------------------------------------------ EIP-8141 instructions (implemented per network)

    /// TXPARAM(0x01): the transaction's nonce (equal to the account nonce before approval).
    function _txNonce() internal view virtual returns (uint256);

    /// HASCLAIM(verifier, offset, length) over `claim` in memory: true if a PROOF frame of this transaction proved it.
    function _hasClaim(address verifier, bytes memory claim) internal view virtual returns (bool);

    /// APPROVE(scope): ends the frame, approving execution and payment for this account.
    function _approve(uint256 scope) internal virtual;
}
