// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title QRAC proof account, core logic (DRAFT for EIP-8141 with PROOF frames, hegota-devnet-0; not deployed)
/// @notice A post-quantum account for networks without EIP-8250: the LMS signature travels in a PROOF frame, checked by
///         QRACLMSClaimVerifier in pure context, and the account's VERIFY frame only asks the protocol whether that claim
///         exists (HASCLAIM) for the transaction's signature hash, then approves execution and payment (APPROVE 0x3).
///
///         One-time keys without keyed nonces: the account nonce is consumed once, at approval. Transaction nonce n of
///         the current key epoch may only use one-time keys q in [K * r, K * r + K), r = n - epochNonceBase, K = 4: up
///         to three re-sends of the same nonce with a higher fee, each with a fresh key, and the signer's journal
///         guarantees no key signs twice. 1,024 keys give at most 256 transactions per key epoch (fewer in the first one:
///         a new contract's nonce starts at 1); rotateLms() starts a new epoch (new key tree) at the next nonce, and the
///         wallet should rotate with a margin. Only for networks without EIP-8250, where TXPARAM(0x01) is the account
///         nonce.
///
///         Changing scheme: switchToLeanSphincs() makes the account accept a protocol leanSPHINCS claim (stateless,
///         verified by the protocol for about 13,200 gas) instead, and requires a claim by the new key in the same
///         transaction (proof of possession); rotateLms() goes back to LMS. Both are only callable by the account itself,
///         in a SENDER frame of a transaction its current scheme approved.
///
///         rotateLms() also requires proof of possession: a claim by the new tree's last one-time key (POSSESSION_KEY,
///         1023) over the same signature hash, so a wrong public key can never be installed. That key is reserved for
///         this: validate() never accepts it, so the last window of a tree (relative nonce 255) has three keys. The
///         rotation frame writes a new lmsKeyUsed slot: give it state gas (about 100,000), and check its status before
///         signing with the new tree.
///
/// @dev    The EIP-8141 opcodes (TXPARAM 0xb0, HASCLAIM 0xb4, APPROVE 0xaa as of spec@4ac9c0fd) are behind the virtual
///         functions below: their numbers are confirmed only when the network launches, and solc does not know them.
///         The VERIFY frame data is `validate(uint32 q)`: it is covered by the signature hash, so q cannot be changed.
///         The PROOF frame carries msg = 0, which the protocol resolves to the signature hash; validate() asks for the
///         claim over TXPARAM(0x08). Deploy with the full init code (a bare clone would have no scheme and approve
///         nothing).
abstract contract QRACProofAccountCore {
    uint256 public constant LEAVES_PER_NONCE = 4;
    uint256 public constant CAPACITY = 1024;
    /// The one-time key a new tree signs with in its rotation transaction; never accepted by validate().
    uint32 public constant POSSESSION_KEY = 1023;
    address public constant LEANSPHINCS_VERIFIER = address(0x81a3); // provisional devnet assignment (EIP-8141)
    uint8 public constant SCHEME_LMS = 1;
    uint8 public constant SCHEME_LEANSPHINCS = 2;
    uint256 internal constant APPROVE_EXECUTION_AND_PAYMENT = 0x3;
    /// LMS_SHA256_M32_H10 || LMOTS_SHA256_N32_W4: the only parameter set this account accepts (CAPACITY assumes H10).
    bytes8 internal constant LMS_H10_W4 = 0x0000000600000003;

    address public immutable lmsClaimVerifier;

    uint8 public scheme;
    uint64 public epoch;
    uint64 public epochNonceBase;
    bytes public lmsPublicKey; // 56 bytes: u32 lmsType || u32 otsType || I || root
    bytes32 public leanPublicKey;
    /// keccak256 of every LMS public key this account ever installed. A key tree is never installed twice: its used
    /// one-time keys would become valid again under a new epochNonceBase.
    mapping(bytes32 => bool) public lmsKeyUsed;

    error NotSelf();
    error BadPublicKey();
    error NonceBeforeEpoch();
    error KeyOutsideWindow(uint256 q, uint256 from, uint256 to);
    error KeyTreeExhausted();
    error NoClaim();
    error UnknownScheme();
    error BadVerifier();
    error KeyAlreadyUsed(bytes32 fingerprint);
    error KeyReservedForRotation();

    event SchemeChanged(uint8 scheme, uint64 epoch, uint64 epochNonceBase);

    constructor(address lmsClaimVerifier_, bytes memory initialLmsPublicKey) {
        if (initialLmsPublicKey.length != 56 || bytes8(initialLmsPublicKey) != LMS_H10_W4) revert BadPublicKey();
        if (lmsClaimVerifier_.code.length == 0) revert BadVerifier();
        lmsClaimVerifier = lmsClaimVerifier_;
        lmsPublicKey = initialLmsPublicKey;
        lmsKeyUsed[keccak256(initialLmsPublicKey)] = true;
        scheme = SCHEME_LMS;
    }

    // ------------------------------------------------------------------ the VERIFY frame

    /// @notice VERIFY-frame entry point: approves execution and payment only if this transaction carries a valid
    ///         post-quantum claim of the current scheme over its signature hash.
    /// @param q One-time key of the LMS signature (ignored for leanSPHINCS). Signed: it is part of the frame data.
    function validate(uint32 q) external {
        bytes32 h = _sigHash();
        if (scheme == SCHEME_LMS) {
            uint256 n = _txNonce();
            if (n < epochNonceBase) revert NonceBeforeEpoch();
            uint256 from = (n - epochNonceBase) * LEAVES_PER_NONCE;
            if (from + LEAVES_PER_NONCE > CAPACITY) revert KeyTreeExhausted();
            if (q < from || q >= from + LEAVES_PER_NONCE) revert KeyOutsideWindow(q, from, from + LEAVES_PER_NONCE);
            if (q == POSSESSION_KEY) revert KeyReservedForRotation();
            if (!_hasClaim(lmsClaimVerifier, claimKey(q), h)) revert NoClaim();
        } else if (scheme == SCHEME_LEANSPHINCS) {
            if (!_hasClaim(LEANSPHINCS_VERIFIER, leanPublicKey, h)) revert NoClaim();
        } else {
            revert UnknownScheme();
        }
        _approve(APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// @notice The claim key QRACLMSClaimVerifier proves for one-time key q of the current LMS key.
    function claimKey(uint32 q) public view returns (bytes32) {
        return keccak256(abi.encodePacked(lmsPublicKey, bytes4(q)));
    }

    /// @notice The claim key of one-time key q of any LMS public key (for the rotation's proof of possession).
    function claimKeyOf(bytes memory publicKey, uint32 q) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(publicKey, bytes4(q)));
    }

    // ------------------------------------------------------------------ scheme changes (SENDER frames to itself)

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    /// @notice New LMS key tree (also the way back from leanSPHINCS). It starts at the next nonce.
    function rotateLms(bytes calldata newLmsPublicKey) external onlySelf {
        if (newLmsPublicKey.length != 56 || bytes8(newLmsPublicKey[0:8]) != LMS_H10_W4) revert BadPublicKey();
        // any key tree installed before (the current one, or one left for leanSPHINCS) would make its used one-time
        // keys valid again in the new epoch
        bytes32 fingerprint = keccak256(newLmsPublicKey);
        if (lmsKeyUsed[fingerprint]) revert KeyAlreadyUsed(fingerprint);
        // proof of possession: the new tree's reserved key signed this same transaction
        if (!_hasClaim(lmsClaimVerifier, claimKeyOf(newLmsPublicKey, POSSESSION_KEY), _sigHash())) revert NoClaim();
        lmsKeyUsed[fingerprint] = true;
        lmsPublicKey = newLmsPublicKey;
        epoch += 1;
        epochNonceBase = uint64(_txNonce() + 1);
        scheme = SCHEME_LMS;
        emit SchemeChanged(SCHEME_LMS, epoch, epochNonceBase);
    }

    /// @notice Accept a protocol leanSPHINCS claim instead of LMS (stateless: no one-time key window).
    function switchToLeanSphincs(bytes32 newLeanPublicKey) external onlySelf {
        if (newLeanPublicKey == bytes32(0)) revert BadPublicKey();
        // proof of possession: this transaction also carries a leanSPHINCS claim by the new key over its signature hash
        if (!_hasClaim(LEANSPHINCS_VERIFIER, newLeanPublicKey, _sigHash())) revert NoClaim();
        leanPublicKey = newLeanPublicKey;
        scheme = SCHEME_LEANSPHINCS;
        emit SchemeChanged(SCHEME_LEANSPHINCS, epoch, epochNonceBase);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ EIP-8141 opcodes (implemented per network)

    /// TXPARAM(0x01): the transaction's nonce (equal to the account nonce before approval).
    function _txNonce() internal view virtual returns (uint256);

    /// TXPARAM(0x08): the transaction's signature hash.
    function _sigHash() internal view virtual returns (bytes32);

    /// HASCLAIM(verifier, key, msg): 1 if a PROOF frame of this transaction proved that claim.
    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal view virtual returns (bool);

    /// APPROVE(scope): ends the frame, approving execution and payment for this account.
    function _approve(uint256 scope) internal virtual;
}
